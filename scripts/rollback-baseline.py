#!/usr/bin/env python3
"""Rollback pair: the previous published release, verified against its exact successful signed run.

By default the previous release is resolved from GitHub: the highest `v0.x.y` tag not newer than
VERSION that is not this commit. That is the release the KaiCorp CD host is running when it
reaches this candidate, because it promotes releases one at a time and in order. A reviewed
`release/rollback.json` still overrides the resolution when an exact pair must be pinned by hand.
Either way the run, tag, source and signed digest are verified before anything is built.

The first release has nothing to return to. It is built in bootstrap mode (image "none") only
while the repository has no other release tag at all and `release/deploy.json` says manual:
once one tag exists, every candidate is tested against a published release or refused.

`policy` decides the CD lane from `release/deploy.json`: a changed contract label or any change
to the SQLite schema/writer/readiness files since the previous release can never be automatic.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.request import Request, urlopen

REPO = "Ulzuhan/analyticsdrop"
IMAGE = "ghcr.io/ulzuhan/analyticsdrop"
ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "release/rollback.json"
POLICY = ROOT / "release/deploy.json"
MAJOR = "0"
CONTRACT = "analyticsdrop-sqlite-v1"
WORKFLOW = ".github/workflows/release.yml"
# Schema, SQLite writer and readiness. A change here needs a migration review, never an unattended deploy.
PERSISTENCE = ("internal/database/",)


class Refused(RuntimeError):
    pass


def read_policy(path=POLICY):
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or data.get("deploy") not in ("auto", "manual") or set(data) - {"deploy", "reason"}:
        raise Refused("release/deploy.json must be {\"deploy\": \"auto\"} or manual with a reason")
    if data["deploy"] == "manual" and not (isinstance(data.get("reason"), str) and 0 < len(data["reason"]) <= 300):
        raise Refused("a manual release must explain why in release/deploy.json")
    return data


def baseline(path=CONFIG, policy_path=POLICY):
    if path == CONFIG and not path.exists():
        return resolve(policy_path)
    data = json.loads(path.read_text())
    if (set(data) != {"version", "digest", "source", "run", "attempt", "store_contract"}
            or not re.fullmatch(MAJOR + r"\.\d+\.\d+", data.get("version", ""))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", data.get("digest", ""))
            or not re.fullmatch(r"[a-f0-9]{40}", data.get("source", ""))
            or type(data.get("run")) is not int or data["run"] < 1
            or type(data.get("attempt")) is not int or data["attempt"] < 1
            or data.get("store_contract") != CONTRACT):
        raise Refused("exact reviewed " + MAJOR + ".x rollback release required")
    return data


def version(text):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text or "")
    if not match:
        raise Refused("not a release version: " + str(text))
    return tuple(int(part) for part in match.groups())


def current_version():
    path = ROOT / "VERSION"
    if path.is_symlink() or not path.is_file():
        raise Refused("regular VERSION file required")
    value = path.read_text().strip()
    if not re.fullmatch(MAJOR + r"\.\d+\.\d+", value):
        raise Refused("VERSION must hold a " + MAJOR + ".x.y version")
    return value


def head():
    result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    if result.returncode or not re.fullmatch(r"[a-f0-9]{40}", result.stdout.strip()):
        raise Refused("cannot read the commit under test")
    return result.stdout.strip()


def registry_digest(tag):
    """Index digest that GHCR serves for X.Y.Z. The signed-subject check in verify() re-proves it."""
    name = IMAGE.split("/", 1)[1]
    with urlopen(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{name}:pull", timeout=30) as response:
        token = json.loads(response.read(65536))["token"]
    request = Request(f"https://ghcr.io/v2/{name}/manifests/{tag[1:]}", method="HEAD", headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"})
    with urlopen(request, timeout=30) as response:
        digest = response.headers.get("Docker-Content-Digest", "")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise Refused("registry did not return an index digest for " + tag)
    return digest


# The registry and build attestations retain the original source revisions.
# Pin both the current Git object and the original successful run. Only the
# Git comparison uses the new revision. Verification always uses the original.
_HISTORICAL = {
    ("v0.4.0", "e15afffabc8b4d265c0dfc85a223c4816edd0b8e"): (
        48641169364, "32ec6e1956c9528c6afb2793346968bd7d93a7f6fc41a67d69fc7ef10b7d633b",
    ),
}


def _published_source(tag, current, runs):
    import hashlib

    pinned = _HISTORICAL.get((tag, current))
    if pinned is None:
        return current
    run_id, expected = pinned
    for run in runs:
        original = run.get("head_sha", "")
        if (run.get("id") == run_id and run.get("path") == WORKFLOW
                and run.get("event") == "push" and run.get("head_branch") == tag
                and run.get("status") == "completed" and run.get("conclusion") == "success"
                and (run.get("head_repository") or {}).get("full_name") == REPO
                and isinstance(original, str) and re.fullmatch(r"[0-9a-f]{40}", original)
                and hashlib.sha256(original.encode()).hexdigest() == expected):
            return original
    raise Refused("the original release record does not match the pinned source for " + tag)


def _comparison_commit(source):
    import hashlib

    fingerprint = hashlib.sha256(source.encode()).hexdigest()
    for (_, current), (_, expected) in _HISTORICAL.items():
        if fingerprint == expected:
            return current
    return source


def resolve(policy_path=POLICY):
    """Highest v0.x.y tag <= VERSION that is not this commit, with its successful publication run.

    Bootstrap only while no other release tag exists, and only with deploy: manual. A release tag
    without a successful publication, or a VERSION older than every release, is refused, never
    skipped: skipping it would build the next release without a return rehearsal.
    """
    wanted, here = version(current_version()), head()
    tags = command("gh", "api", f"repos/{REPO}/tags?per_page=100")
    if not isinstance(tags, list) or len(tags) >= 100:
        raise Refused("unexpected tag listing")
    others = [(version(t["name"]), t["name"], t["commit"]["sha"]) for t in tags
              if re.fullmatch(r"v" + MAJOR + r"\.\d+\.\d+", t.get("name", ""))
              and t.get("commit", {}).get("sha") != here]
    if not others:
        if read_policy(policy_path)["deploy"] != "manual":
            raise Refused("no previous " + MAJOR + ".x release to return to: the first release needs deploy: manual")
        return {"version": "none", "digest": "none", "source": "", "run": 0, "attempt": 0,
                "store_contract": CONTRACT, "bootstrap": True}
    eligible = [entry for entry in others if entry[0] <= wanted]
    if not eligible:
        raise Refused("VERSION is older than every " + MAJOR + ".x release tag")
    _, tag, source = max(eligible)
    runs = command("gh", "api", f"repos/{REPO}/actions/workflows/release.yml/runs"
                   f"?event=push&branch={tag}&status=success&per_page=20").get("workflow_runs", [])
    source = _published_source(tag, source, runs)
    runs = [r for r in runs if r.get("head_sha") == source and r.get("path") == WORKFLOW]
    if not runs:
        raise Refused("no successful publication of " + tag)
    run = max(runs, key=lambda r: r["id"])
    return {"version": tag[1:], "digest": registry_digest(tag), "source": source, "run": run["id"],
            "attempt": run["run_attempt"], "store_contract": CONTRACT}


def changed_persistence(source):
    """Persistence files that differ between the previous release and the commit under test."""
    if not re.fullmatch(r"[a-f0-9]{40}", source or ""):
        raise Refused("exact previous release source required")
    git = ["git", "-C", str(ROOT)]
    if subprocess.run(git + ["cat-file", "-e", source + "^{commit}"], capture_output=True, timeout=30).returncode:
        if subprocess.run(git + ["fetch", "--quiet", "--no-tags", "--depth=1", "origin", source],
                          capture_output=True, timeout=180).returncode:
            raise Refused("cannot fetch the previous release source")
    result = subprocess.run(git + ["diff", "--name-only", source, "HEAD", "--", *PERSISTENCE],
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise Refused("cannot compare persistence files with the previous release")
    return [line for line in result.stdout.splitlines() if line]


def policy(baseline_contract, candidate_contract, baseline_source, path=POLICY):
    """release/deploy.json decides the CD lane; contract or persistence changes can never be automatic."""
    data = read_policy(path)
    if baseline_contract == "none" and not baseline_source:
        # Bootstrap: resolve() already refused it unless no release tag exists at all.
        if data["deploy"] != "manual":
            raise Refused("the first release, without a previous one, requires deploy: manual")
        return "manual"
    if not baseline_contract or not candidate_contract:
        raise Refused("both contract sets are required")
    if baseline_contract != candidate_contract and data["deploy"] != "manual":
        raise Refused(f"contracts {baseline_contract} -> {candidate_contract} require deploy: manual")
    changed = changed_persistence(_comparison_commit(baseline_source))
    if changed and data["deploy"] != "manual":
        raise Refused("persistence changed since the previous release (" + ", ".join(changed)
                      + "): migration review and deploy: manual required")
    return data["deploy"]


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise Refused(f"{args[0]} {args[1]} failed")
    return json.loads(result.stdout)


def verify(data):
    if data.get("bootstrap"):
        return
    record = command("gh", "api", f"repos/{REPO}/actions/runs/{data['run']}")
    if (record.get("id") != data["run"] or record.get("run_attempt") != data["attempt"]
            or record.get("status") != "completed" or record.get("conclusion") != "success"
            or record.get("event") != "push" or record.get("path") != WORKFLOW
            or record.get("head_branch") != "v" + data["version"] or record.get("head_sha") != data["source"]
            or record.get("repository", {}).get("full_name") != REPO
            or record.get("head_repository", {}).get("full_name") != REPO):
        raise Refused("rollback run/source/tag/attempt is not the reviewed successful release")
    verified = command("gh", "attestation", "verify", "oci://" + IMAGE + "@" + data["digest"],
                       "--repo", REPO, "--signer-workflow", REPO + "/" + WORKFLOW,
                       "--source-digest", data["source"], "--source-ref", "refs/tags/v" + data["version"],
                       "--deny-self-hosted-runners", "--format", "json")
    uri = f"https://github.com/{REPO}/actions/runs/{data['run']}/attempts/{data['attempt']}"
    for entry in verified:
        result = entry.get("verificationResult", {})
        certificate = result.get("signature", {}).get("certificate", {})
        if certificate.get("runInvocationURI") == uri and certificate.get("sourceRepositoryDigest") == data["source"] and any(
                s.get("name") == IMAGE and s.get("digest", {}).get("sha256") == data["digest"].split(":")[1]
                for s in result.get("statement", {}).get("subject", [])):
            return
    raise Refused("rollback signed by another run/attempt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("image", "verify", "policy"))
    parser.add_argument("--baseline-contract")
    parser.add_argument("--candidate-contract")
    parser.add_argument("--baseline-source")
    parser.add_argument("--json", action="store_true", help="print image, version and source of the same resolution")
    args = parser.parse_args()
    if args.action == "policy":
        print(policy(args.baseline_contract, args.candidate_contract, args.baseline_source))
        return
    data = baseline()
    if args.action == "verify":
        verify(data)
    ref = "none" if data.get("bootstrap") else IMAGE + "@" + data["digest"]
    payload = {"image": ref, "version": data["version"], "source": data["source"], "bootstrap": bool(data.get("bootstrap"))}
    print(json.dumps(payload) if args.json else ref)


if __name__ == "__main__":
    try:
        main()
    except (Refused, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(str(error) if isinstance(error, Refused) else type(error).__name__, file=sys.stderr)
        sys.exit(1)
