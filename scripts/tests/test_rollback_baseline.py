"""Synthetic baselines and attestation output; no credentials, network or Docker."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("baseline", Path(__file__).parents[1] / "rollback-baseline.py")
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.data = {"version": "0.8.3", "digest": "sha256:" + "f6" * 32, "source": "1" * 40,
                     "run": 45540000000, "attempt": 1, "store_contract": "analyticsdrop-sqlite-v1"}
        d = self.data
        self.record = {"id": d["run"], "run_attempt": d["attempt"], "status": "completed", "conclusion": "success",
                       "event": "push", "path": ".github/workflows/release.yml", "head_branch": "v" + d["version"],
                       "head_sha": d["source"], "repository": {"full_name": baseline.REPO},
                       "head_repository": {"full_name": baseline.REPO}}
        self.verified = [{"verificationResult": {"signature": {"certificate": {"runInvocationURI":
                         f"https://github.com/{baseline.REPO}/actions/runs/{d['run']}/attempts/{d['attempt']}", "sourceRepositoryDigest":d['source']}},
                         "statement": {"subject": [{"name": baseline.IMAGE, "digest": {"sha256": d['digest'].split(':')[1]}}]}}}]

    def test_reviewed_record_requires_exact_version_digest_source_run_attempt_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rollback.json"
            for key, value in (("version", "latest"), ("version", "1.0.0"), ("version", "0.8"), ("digest", "sha256:bad"),
                               ("source", "main"), ("run", True), ("attempt", 0), ("store_contract", "new-store"), ("store_contract", "go-json-v1")):
                path.write_text(json.dumps(dict(self.data, **{key: value})))
                with self.subTest(key=key), self.assertRaises(baseline.Refused):
                    baseline.baseline(path)

    def test_exact_run_is_bound_to_the_verified_certificate_and_subject(self):
        with patch.object(baseline, "command", side_effect=[self.record, self.verified]) as command:
            baseline.verify(self.data)
        for flag in ("--source-digest", "--source-ref", "--deny-self-hosted-runners", "--signer-workflow"):
            self.assertIn(flag, command.call_args.args)

    def test_red_fork_wrong_tag_source_or_attempt_cannot_become_baseline(self):
        for field, value in (("status", "in_progress"), ("conclusion", "failure"), ("event", "pull_request"),
                             ("head_branch", "main"), ("head_sha", "a" * 40), ("run_attempt", 2),
                             ("head_repository", {"full_name": "fork/analyticsdrop"})):
            with self.subTest(field=field), patch.object(baseline, "command", return_value=dict(self.record, **{field: value})):
                with self.assertRaises(baseline.Refused):
                    baseline.verify(self.data)

    def test_free_predicate_cannot_replace_the_exact_certificate_invocation(self):
        bad = copy.deepcopy(self.verified)
        result = bad[0]["verificationResult"]
        result["statement"]["predicate"] = {"invocationId": result["signature"]["certificate"]["runInvocationURI"]}
        result["signature"]["certificate"]["runInvocationURI"] += "0"
        with patch.object(baseline, "command", side_effect=[self.record, bad]), self.assertRaises(baseline.Refused):
            baseline.verify(self.data)

    def test_another_signed_digest_cannot_pass(self):
        bad = copy.deepcopy(self.verified)
        bad[0]["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "a" * 64
        with patch.object(baseline, "command", side_effect=[self.record, bad]), self.assertRaises(baseline.Refused):
            baseline.verify(self.data)

    def test_certificate_source_must_match_even_with_correct_invocation(self):
        bad=copy.deepcopy(self.verified);bad[0]['verificationResult']['signature']['certificate']['sourceRepositoryDigest']='a'*40
        with patch.object(baseline,'command',side_effect=[self.record,bad]),self.assertRaises(baseline.Refused):baseline.verify(self.data)


class ResolveTests(unittest.TestCase):
    """The previous release comes from GitHub, never from latest or a mutable tag."""

    def tags(self, *pairs):
        return [{"name": name, "commit": {"sha": sha}} for name, sha in pairs]

    def resolve_with(self, version, head, tags, runs, policy='{"deploy": "manual", "reason": "first release"}'):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deploy.json"
            path.write_text(policy)
            with patch.object(baseline, "current_version", return_value=version), \
                    patch.object(baseline, "head", return_value=head), \
                    patch.object(baseline, "registry_digest", return_value="sha256:" + "d" * 64), \
                    patch.object(baseline, "command", side_effect=[tags, {"workflow_runs": runs}]) as command:
                return baseline.resolve(path), command

    def published(self, tag, sha, run_id=7, attempt=1):
        return {"id": run_id, "run_attempt": attempt, "head_sha": sha, "path": ".github/workflows/release.yml",
                "head_branch": tag}

    def test_tag_build_returns_to_the_tag_just_below(self):
        tags = self.tags(("v0.8.4", "e" * 40), ("v0.8.3", "c" * 40), ("v0.8.2", "b" * 40), ("v0.7.1", "a" * 40))
        data, command = self.resolve_with("0.8.4", "e" * 40, tags, [self.published("v0.8.3", "c" * 40)])
        self.assertEqual((data["version"], data["source"], data["run"]), ("0.8.3", "c" * 40, 7))
        self.assertIn("branch=v0.8.3", command.call_args.args[-1])
        self.assertIn("workflows/release.yml", command.call_args.args[-1])

    def test_unbumped_branch_returns_to_the_latest_release(self):
        tags = self.tags(("v0.8.3", "c" * 40), ("v0.8.2", "b" * 40))
        data, _ = self.resolve_with("0.8.3", "f" * 40, tags, [self.published("v0.8.3", "c" * 40)])
        self.assertEqual(data["version"], "0.8.3")

    def test_a_minor_bump_returns_to_the_last_release_of_the_previous_minor(self):
        tags = self.tags(("v0.8.3", "c" * 40), ("v0.8.2", "b" * 40))
        data, _ = self.resolve_with("0.9.0", "f" * 40, tags, [self.published("v0.8.3", "c" * 40)])
        self.assertEqual(data["version"], "0.8.3")

    def test_newer_tags_other_majors_and_noise_are_ignored(self):
        tags = self.tags(("v0.9.0", "e" * 40), ("v1.0.0", "9" * 40), ("latest", "8" * 40),
                         ("v0.8.3-rc1", "7" * 40), ("v0.8.2", "b" * 40))
        data, _ = self.resolve_with("0.8.3", "f" * 40, tags, [self.published("v0.8.2", "b" * 40)])
        self.assertEqual(data["version"], "0.8.2")

    def test_latest_successful_run_of_that_exact_commit(self):
        runs = [self.published("v0.8.3", "c" * 40, 5), self.published("v0.8.3", "c" * 40, 9, 2),
                self.published("v0.8.3", "0" * 40, 12)]
        data, _ = self.resolve_with("0.8.4", "e" * 40, self.tags(("v0.8.3", "c" * 40)), runs)
        self.assertEqual((data["run"], data["attempt"]), (9, 2))

    def test_a_release_tag_without_its_publication_is_refused_never_skipped(self):
        # Even with deploy: manual: once a release tag exists, bootstrap is over.
        with self.assertRaises(baseline.Refused):
            self.resolve_with("0.8.4", "e" * 40, self.tags(("v0.8.3", "c" * 40)), [])
        with self.assertRaises(baseline.Refused):
            self.resolve_with("0.8.4", "e" * 40, self.tags(("v0.8.3", "c" * 40)), [self.published("v0.8.3", "0" * 40)])

    def test_a_version_older_than_every_release_is_refused(self):
        with self.assertRaises(baseline.Refused):
            self.resolve_with("0.8.2", "e" * 40, self.tags(("v0.8.3", "c" * 40)), [self.published("v0.8.3", "c" * 40)])

    def test_bootstrap_only_without_any_other_release_tag_and_with_manual(self):
        for tags in ([], self.tags(("v0.4.0", "c" * 40)), self.tags(("latest", "8" * 40), ("v1.0.0", "9" * 40))):
            with self.subTest(tags=tags):
                data, command = self.resolve_with("0.4.0", "c" * 40, tags, [])
                self.assertTrue(data["bootstrap"])
                self.assertEqual((data["version"], data["digest"], data["source"]), ("none", "none", ""))
                self.assertEqual(command.call_count, 1)
                baseline.verify(data)  # nothing to verify, and no call made
        for policy in ('{"deploy": "auto"}', '{"deploy": "manual"}'):
            with self.subTest(policy=policy), self.assertRaises(baseline.Refused):
                self.resolve_with("0.4.0", "c" * 40, [], [], policy)

    def test_reviewed_pin_overrides_the_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rollback.json"
            pinned = {"version": "0.8.2", "digest": "sha256:" + "b" * 64, "source": "3" * 40, "run": 1,
                      "attempt": 1, "store_contract": "analyticsdrop-sqlite-v1"}
            path.write_text(json.dumps(pinned))
            with patch.object(baseline, "resolve") as resolve:
                self.assertEqual(baseline.baseline(path), pinned)
            resolve.assert_not_called()


class PolicyTests(unittest.TestCase):
    CONTRACTS = "analyticsdrop-sqlite-v1,image-only,oidc-subject-v2,sqlite-ro-v1"
    SOURCE = "c" * 40

    def policy(self, text, before=CONTRACTS, after=CONTRACTS, changed=()):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deploy.json"
            path.write_text(text)
            with patch.object(baseline, "changed_persistence", return_value=list(changed)) as diff:
                result = baseline.policy(before, after, self.SOURCE, path)
            diff.assert_called_once_with(self.SOURCE)
            return result

    def test_auto_and_manual_with_reason(self):
        self.assertEqual(self.policy('{"deploy": "auto"}'), "auto")
        self.assertEqual(self.policy('{"deploy": "manual", "reason": "new SQLite column"}'), "manual")

    def test_changed_contract_cannot_be_automatic(self):
        changed = self.CONTRACTS.replace("oidc-subject-v2", "oidc-subject-v3")
        with self.assertRaises(baseline.Refused):
            baseline.policy(self.CONTRACTS, changed, self.SOURCE, self._auto())
        self.assertEqual(self.policy('{"deploy": "manual", "reason": "auth v3"}', after=changed), "manual")

    def _auto(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "deploy.json"
        path.write_text('{"deploy": "auto"}')
        return path

    def test_changed_persistence_cannot_be_automatic(self):
        with self.assertRaises(baseline.Refused) as caught:
            self.policy('{"deploy": "auto"}', changed=["internal/database/schema.go"])
        self.assertIn("internal/database/schema.go", str(caught.exception))
        self.assertEqual(self.policy('{"deploy": "manual", "reason": "schema"}', changed=["internal/database/schema.go"]),
                         "manual")

    def test_malformed_policy_or_missing_contracts_are_refused(self):
        for text in ('{"deploy": "yes"}', '{"deploy": "manual"}', '{"deploy": "auto", "extra": 1}', '[]'):
            with self.subTest(text=text), self.assertRaises(baseline.Refused):
                self.policy(text)
        with self.assertRaises(baseline.Refused):
            baseline.policy("", self.CONTRACTS, self.SOURCE, self._auto())

    def test_bootstrap_lane_is_manual_and_compares_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deploy.json"
            path.write_text('{"deploy": "manual", "reason": "first release"}')
            with patch.object(baseline, "changed_persistence") as diff:
                self.assertEqual(baseline.policy("none", self.CONTRACTS, "", path), "manual")
            diff.assert_not_called()
        with self.assertRaises(baseline.Refused):
            baseline.policy("none", self.CONTRACTS, "", self._auto())
        # A real previous release never takes the bootstrap lane.
        with self.assertRaises(baseline.Refused):
            baseline.policy("none", self.CONTRACTS, self.SOURCE, self._auto())

    def test_repository_policy_is_valid(self):
        with patch.object(baseline, "changed_persistence", return_value=[]):
            self.assertIn(baseline.policy(self.CONTRACTS, self.CONTRACTS, self.SOURCE), ("auto", "manual"))


class PersistenceDiffTests(unittest.TestCase):
    def run_git(self, results):
        calls = []
        def fake(args, **kwargs):
            calls.append(args)
            return results.pop(0)
        return fake, calls

    def test_present_source_is_compared_only_on_persistence_paths(self):
        fake, calls = self.run_git([subprocess.CompletedProcess([], 0, b"", b""),
                                    subprocess.CompletedProcess([], 0, "internal/database/db.go\n", "")])
        with patch.object(baseline.subprocess, "run", side_effect=fake):
            self.assertEqual(baseline.changed_persistence("c" * 40), ["internal/database/db.go"])
        self.assertEqual(calls[-1][-3:], ["HEAD", "--", "internal/database/"])
        self.assertNotIn("fetch", [arg for call in calls for arg in call])

    def test_missing_source_is_fetched_and_failures_are_closed(self):
        fake, calls = self.run_git([subprocess.CompletedProcess([], 1, b"", b""),
                                    subprocess.CompletedProcess([], 0, b"", b""),
                                    subprocess.CompletedProcess([], 0, "", "")])
        with patch.object(baseline.subprocess, "run", side_effect=fake):
            self.assertEqual(baseline.changed_persistence("c" * 40), [])
        self.assertIn("fetch", calls[1])
        fake, _ = self.run_git([subprocess.CompletedProcess([], 1, b"", b""), subprocess.CompletedProcess([], 1, b"", b"")])
        with patch.object(baseline.subprocess, "run", side_effect=fake), self.assertRaises(baseline.Refused):
            baseline.changed_persistence("c" * 40)
        for source in ("", "main", "c" * 39):
            with self.subTest(source=source), self.assertRaises(baseline.Refused):
                baseline.changed_persistence(source)

