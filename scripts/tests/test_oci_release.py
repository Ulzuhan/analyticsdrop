import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("oci_release", ROOT / "scripts/oci-release.py")
oci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oci)

SOURCE_SHA = "a" * 40
ROLLBACK_DIGEST = oci.REPOSITORY + "@sha256:" + ("b" * 64)


def _write_blob(layout: Path, data: bytes) -> dict:
    hex_digest = hashlib.sha256(data).hexdigest()
    blob_dir = layout / "blobs/sha256"
    blob_dir.mkdir(parents=True, exist_ok=True)
    (blob_dir / hex_digest).write_bytes(data)
    return {"digest": "sha256:" + hex_digest, "size": len(data)}


def build_synthetic_layout(layout: Path, arch: str, version: str, rollback_ref: str):
    layer_desc = _write_blob(layout, b"layer-" + arch.encode())
    cfg_obj = {
        "architecture": arch,
        "os": "linux",
        "config": {
            "Labels": {
                "org.opencontainers.image.revision": SOURCE_SHA,
                "org.opencontainers.image.version": version,
                "io.kaicorp.analyticsdrop.rollback-image": rollback_ref,
                **oci.CONTRACTS,
            }
        },
    }
    cfg_desc = _write_blob(layout, json.dumps(cfg_obj).encode())
    manifest_obj = {"schemaVersion": 2, "config": cfg_desc, "layers": [layer_desc]}
    manifest_desc = _write_blob(layout, json.dumps(manifest_obj).encode())
    manifest_desc["platform"] = {"os": "linux", "architecture": arch}

    sbom_desc = _write_blob(layout, json.dumps({"predicateType": "https://spdx.dev/Document"}).encode())
    prov_desc = _write_blob(layout, json.dumps({"predicateType": "https://slsa.dev/provenance/v1"}).encode())
    att_cfg_desc = _write_blob(layout, json.dumps({"architecture": "unknown", "os": "unknown"}).encode())
    att_manifest_desc = _write_blob(layout, json.dumps({"schemaVersion": 2, "config": att_cfg_desc, "layers": [sbom_desc, prov_desc]}).encode())
    att_manifest_desc["annotations"] = {
        "vnd.docker.reference.type": "attestation-manifest",
        "vnd.docker.reference.digest": manifest_desc["digest"],
    }

    root_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [manifest_desc, att_manifest_desc],
    }
    root_bytes = json.dumps(root_obj, separators=(",", ":")).encode()
    root_desc = _write_blob(layout, root_bytes)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    (layout / "index.json").write_text(json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", **root_desc}],
    }))
    return root_desc["digest"], root_bytes


class OciReleaseTests(unittest.TestCase):
    def test_verify_and_merge_multiarch_with_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "VERSION").write_text("0.4.0\n")
            (t / "release").mkdir()
            (t / "release/deploy.json").write_text('{"deploy":"manual","reason":"bootstrap"}')

            amd64_layout = t / "amd64"
            arm64_layout = t / "arm64"
            merged_layout = t / "merged"
            d_amd, b_amd = build_synthetic_layout(amd64_layout, "amd64", "0.4.0", "none")
            d_arm, b_arm = build_synthetic_layout(arm64_layout, "arm64", "0.4.0", "none")

            def fake_cmd(*args):
                if args[:3] == ("skopeo", "inspect", "--raw"):
                    target = Path(args[3].removeprefix("oci:"))
                    if target == amd64_layout:
                        return b_amd
                    if target == arm64_layout:
                        return b_arm
                    idx = json.loads((target / "index.json").read_text())
                    hex_d = idx["manifests"][0]["digest"].split(":")[1]
                    return (target / "blobs/sha256" / hex_d).read_bytes()
                raise AssertionError(f"unexpected command: {args}")

            with mock.patch.object(oci, "command", side_effect=fake_cmd):
                merged_digest = oci.merge(
                    amd64_layout, d_amd, arm64_layout, d_arm, SOURCE_SHA, merged_layout,
                    rollback_ref="none", root=t,
                )
                self.assertTrue(oci.DIGEST.fullmatch(merged_digest))

    def test_validate_rollback_ref_rejects_none_when_auto(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "deploy.json"
            p.write_text('{"deploy":"auto"}')
            with self.assertRaises(oci.Refused):
                oci.validate_rollback_ref("none", policy_path=p)
            self.assertEqual(oci.validate_rollback_ref(ROLLBACK_DIGEST, policy_path=p), ROLLBACK_DIGEST)

    def test_publication_context_requires_matching_version_and_repo(self):
        env = {
            "GITHUB_REF": "refs/tags/v" + oci.release_version(),
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REPOSITORY": "Ulzuhan/analyticsdrop",
            "GITHUB_SHA": SOURCE_SHA,
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(oci.publication_context(SOURCE_SHA), oci.release_version())
        with mock.patch.dict(os.environ, {**env, "GITHUB_REF": "refs/tags/v0.0.0"}, clear=False):
            with self.assertRaises(oci.Refused):
                oci.publication_context(SOURCE_SHA)


if __name__ == "__main__":
    unittest.main()
