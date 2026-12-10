#!/usr/bin/env python3
"""Synthetic container runtime & SQLite compatibility rehearsal; never touches live data."""
import argparse
import contextlib
import http.server
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = {
    "auth-contract": "oidc-subject-v2",
    "readiness-contract": "sqlite-ro-v1",
    "store-contract": "analyticsdrop-sqlite-v1",
    "data-action": "image-only",
}
SYNTHETIC_SECRET = "synthetic-only-" * 3
ISSUER = "https://id.example.invalid/auth/v1"


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"synthetic command failed: {' '.join(args[:3])}: {result.stderr.strip()}")
    return result.stdout.strip()


def inventory(root):
    allowed = {"analyticsdrop.db", "analyticsdrop.db-wal", "analyticsdrop.db-shm"}
    if any(p.is_symlink() or not p.is_file() or p.name not in allowed for p in root.iterdir()):
        raise ValueError("unexpected associated file: manual backup/format review")


def integrity(db):
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def schema(db):
    def normalized(conn):
        return sorted(
            (kind, name, " ".join(sql.split()))
            for kind, name, sql in conn.execute("SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL")
        )
    expected = sqlite3.connect(":memory:")
    for sql in re.findall(r"`(CREATE.*?)`", (ROOT / "internal/database/schema.go").read_text(), re.S):
        expected.execute(sql)
    actual_schema, expected_schema = normalized(db), normalized(expected)
    expected.close()
    if actual_schema != expected_schema:
        raise ValueError("foreign, partial or changed schema: manual migration review")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(base, path, method="GET", data=None, headers=None):
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        base + path,
        data=payload,
        method=method,
        headers={"Content-Type": "application/json", "Host": "stats.example.invalid", **(headers or {})},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.code, response.read(), response.headers


@contextlib.contextmanager
def serve(image, data, oidc=None):
    assert data.parent.name.startswith("analyticsdrop-image-") and data.name == "data"
    assert image.startswith("sha256:") or image.startswith("ghcr.io/ulzuhan/analyticsdrop@sha256:")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    name = "analyticsdrop-image-" + uuid.uuid4().hex
    args = [
        "docker", "run", "--detach", "--name", name, "--network", "host", "--init",
        "--stop-timeout", "10", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--user", "10001:10001",
        "--pids-limit", "128", "--memory", "128m", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=32m",
        "--mount", "type=bind,source=" + str(data) + ",target=/data",
        "--health-cmd", f"wget -q --spider http://127.0.0.1:{port}/healthz",
        "-e", "ANALYTICSDROP_HOST=127.0.0.1",
        "-e", "ANALYTICSDROP_PORT=" + str(port),
        "-e", "ANALYTICSDROP_DB_PATH=/data/analyticsdrop.db",
        "-e", "ANALYTICSDROP_PUBLIC_HOST=stats.example.invalid",
        "-e", "ANALYTICSDROP_SESSION_SECRET=" + SYNTHETIC_SECRET,
        "-e", "ANALYTICSDROP_SITE_KEY_PEPPER=synthetic-pepper",
    ]
    if oidc:
        args += [
            "-e", "ANALYTICSDROP_OIDC_ISSUER=" + ISSUER,
            "-e", "ANALYTICSDROP_OIDC_INTERNAL_BASE=" + oidc,
            "-e", "ANALYTICSDROP_OIDC_CLIENT_ID=synthetic",
            "-e", "ANALYTICSDROP_OIDC_CLIENT_SECRET=synthetic",
            "-e", "ANALYTICSDROP_OIDC_REDIRECT_URI=https://stats.example.invalid/auth/callback",
            "-e", "ANALYTICSDROP_ADMIN_GROUP=analyticsdrop-admins",
        ]
    else:
        # Loopback-only dev identity belongs solely to this disposable fixture.
        args += ["-e", "ANALYTICSDROP_DEV_MODE=true"]
    cid = command(*args, image)
    assert re.fullmatch(r"[a-f0-9]{64}", cid)
    base = "http://127.0.0.1:" + str(port)
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                status, body, _ = request(base, "/healthz")
                assert status == 200 and json.loads(body).get("status") == "ok"
                rstatus, rbody, _ = request(base, "/readyz")
                assert rstatus == 200 and json.loads(rbody) == {
                    "status": "ready", "service": "analyticsdrop", "sqlite": "ready",
                }
                break
            except (OSError, AssertionError):
                if time.monotonic() >= deadline:
                    raise RuntimeError("synthetic runtime health/readiness timeout")
                time.sleep(0.2)
        yield base
    finally:
        command("docker", "stop", "--time", "10", cid)
        command("docker", "rm", cid)


def oidc_smoke(image, data):
    """Discovery over the internal base, the login redirect with PKCE, and a closed dashboard.

    The provider only answers discovery and JWKS: no code is ever exchanged, so nothing here
    can sign anyone in.
    """
    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            internal = "http://127.0.0.1:" + str(self.server.server_port) + "/auth/v1"
            if self.path == "/auth/v1/.well-known/openid-configuration":
                body = {"issuer": ISSUER, "authorization_endpoint": internal + "/authorize",
                        "token_endpoint": internal + "/token", "jwks_uri": internal + "/jwks",
                        "userinfo_endpoint": internal + "/userinfo",
                        "response_types_supported": ["code"], "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"]}
            elif self.path == "/auth/v1/jwks":
                body = {"keys": []}
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

    provider = http.server.HTTPServer(("127.0.0.1", 0), Provider)
    thread = threading.Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    try:
        with serve(image, data, "http://127.0.0.1:" + str(provider.server_port)) as base:
            assert request(base, "/s/", headers={"Accept": "application/json"})[0] == 401
            status, _, headers = request(base, "/s/", headers={"Accept": "text/html"})
            assert status == 303 and headers["Location"] == "/auth/login"
            status, _, headers = request(base, "/auth/login")
            target = urllib.parse.urlsplit(headers["Location"])
            query = urllib.parse.parse_qs(target.query)
            # The browser is sent to the public issuer, never to the internal base.
            assert status == 303 and (target.scheme, target.netloc, target.path) == ("https", "id.example.invalid", "/auth/v1/authorize")
            assert query["code_challenge_method"] == ["S256"] and query["response_type"] == ["code"]
            assert query["client_id"] == ["synthetic"]
            assert query["redirect_uri"] == ["https://stats.example.invalid/auth/callback"]
            assert len(query["state"]) == len(query["code_challenge"]) == 1 and query["state"][0] and query["code_challenge"][0]
            # A callback without the state cookie it was issued with is refused.
            assert request(base, "/auth/callback?code=synthetic&state=" + query["state"][0])[0] == 400
    finally:
        provider.shutdown()
        provider.server_close()
        thread.join(timeout=2)


def exercise_runtime(base, data, domain, path):
    status, body, _ = request(base, "/b.js")
    assert status == 200 and len(body) < 1024
    pstatus, pbody, _ = request(base, "/privacy/", headers={"Accept": "application/json"})
    assert pstatus == 200 and json.loads(pbody)["cookies"] is False

    cstatus, cbody, _ = request(base, "/s/", "POST", {"domain": domain})
    assert cstatus == 201
    created = json.loads(cbody)
    sid, key = created["id"], created["write_key"]

    istatus, _, _ = request(
        base, "/a/e", "POST",
        {"sid": sid, "key": key, "path": path, "ref": "https://example.org/post"},
        headers={"X-Write-Key": key},
    )
    assert istatus == 204
    return sid, key


def wait_views(db_path, sid, min_views):
    deadline = time.monotonic() + 10
    while True:
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute("SELECT COALESCE(SUM(views), 0) FROM day_stat WHERE site_id=?", (sid,)).fetchone()
            if row and row[0] >= min_views:
                return row[0]
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {min_views} flushed views for {sid}")
        time.sleep(0.1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--baseline", required=True, help="previous signed release or 'none' on bootstrap")
    parser.add_argument("--baseline-version", required=True)
    parser.add_argument("--baseline-source", default="")
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()

    c = json.loads(command("docker", "image", "inspect", args.candidate))[0]
    assert c["Id"] == args.candidate
    assert c["Architecture"] == args.arch and c["Os"] == "linux"
    assert c["Config"]["User"] == "analyticsdrop:analyticsdrop"
    assert c["Config"]["Labels"]["io.kaicorp.analyticsdrop.rollback-image"] == args.baseline
    release = (ROOT / "VERSION").read_text().strip()
    assert c["Config"]["Labels"]["org.opencontainers.image.version"] == release
    # The binary reports the same release the label declares.
    assert command("docker", "run", "--rm", "--network", "none", "--user", "10001:10001", args.candidate, "version") == release
    for name, value in CONTRACTS.items():
        assert c["Config"]["Labels"]["io.kaicorp.analyticsdrop." + name] == value

    bootstrap = args.baseline == "none"
    if not bootstrap:
        assert re.fullmatch(r"ghcr\.io/ulzuhan/analyticsdrop@sha256:[a-f0-9]{64}", args.baseline)
        assert re.fullmatch(r"0\.\d+\.\d+", args.baseline_version) and re.fullmatch(r"[a-f0-9]{40}", args.baseline_source)
        command("docker", "pull", args.baseline)
        prev = json.loads(command("docker", "image", "inspect", args.baseline))[0]
        assert prev["Config"]["Labels"]["org.opencontainers.image.revision"] == args.baseline_source
        assert prev["Id"] != c["Id"]

    with tempfile.TemporaryDirectory(prefix="analyticsdrop-image-") as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        data = root / "data"
        data.mkdir(mode=0o777)
        data.chmod(0o777)

        if not bootstrap:
            with serve(args.baseline, data) as base:
                sid, key = exercise_runtime(base, data, "baseline.example.invalid", "/before")
            assert wait_views(data / "analyticsdrop.db", sid, 1) >= 1

        with serve(args.candidate, data) as base:
            csid, ckey = exercise_runtime(base, data, "candidate.example.invalid", "/after")
            # Also verify key rotation while container runs.
            rstatus, rbody, _ = request(base, f"/s/{csid}/rotate-key", "POST", {})
            assert rstatus == 200
            new_key = json.loads(rbody)["write_key"]
            assert request(base, "/a/e", "POST", {"sid": csid, "key": ckey, "path": "/old"})[0] == 401
            assert request(base, "/a/e", "POST", {"sid": csid, "key": new_key, "path": "/rotated"})[0] == 204

        assert wait_views(data / "analyticsdrop.db", csid, 2) >= 2
        oidc_smoke(args.candidate, data)
        db = sqlite3.connect(data / "analyticsdrop.db")
        integrity(db)
        schema(db)
        inventory(data)
        src = sqlite3.connect("file:" + str(data / "analyticsdrop.db") + "?mode=ro", uri=True)
        backup = sqlite3.connect(root / "backup.db")
        src.backup(backup)
        integrity(backup)
        schema(backup)
        backup.close()
        src.close()
        db.close()

        if not bootstrap:
            with serve(args.baseline, data) as base:
                dstatus, dbody, _ = request(base, f"/s/{csid}?from=7", headers={"Accept": "application/json"})
                assert dstatus == 200 and json.loads(dbody)["stats"]["total"] >= 2
            oidc_smoke(args.baseline, data)

        if args.report:
            args.report.write_text(json.dumps({
                "status": "passed",
                "arch": args.arch,
                "bootstrap": bootstrap,
                "candidate": {"runtime_id": c["Id"], "source": c["Config"]["Labels"]["org.opencontainers.image.revision"]},
                "checks": ["uid 10001", "healthz + readyz", "privacy + beacon <1KB", "ingest + key rotation", "OIDC discovery/login/PKCE",
                           "WAL backup integrity/schema"],
            }, indent=2) + "\n")
    print(f"PASS: synthetic runtime and SQLite rehearsal passed on {args.arch} (bootstrap={bootstrap})")


if __name__ == "__main__":
    main()
