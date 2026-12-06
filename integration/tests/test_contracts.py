"""Synthetic offline fixtures only; zero runtime experiments or external commands."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from integration.harness import contracts as c

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


class ContractsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.run = "1" * 32
        directory = self.root / self.run
        directory.mkdir()
        self.lock = c.load_json(c.ROOT / "locks/dependencies-v1.json")
        policy = c.load_json(c.ROOT / "config/resource-policy-v1.json")
        budgets = {k: policy[k] for k in ("min_cpus", "min_memory_bytes", "min_disk_bytes", "max_incremental_disk_bytes", "reserve_disk_bytes", "max_evidence_bytes", "retention_days")}
        self.cfg = dict(schema_version="aegis.integration.input/v1", repository=c.REPOSITORY,
                        candidate_commit="a" * 40, candidate_tree="b" * 40,
                        harness_revision="c" * 40, run_id=self.run,
                        cluster_name="aegis-ci-" + self.run, context="kind-aegis-ci-" + self.run,
                        run_dir=str(directory), kubeconfig=str(directory / "kubeconfig"),
                        artifacts=str(directory / "artifacts"), kind_config=str(directory / "kind.yaml"),
                        ownership_marker="aegis.integration/v1:" + self.run,
                        docker_context="ci-local", docker_endpoint="unix:///var/run/docker.sock",
                        docker_daemon_id_sha256="9" * 64, os="linux", architecture="amd64", lock_reference="integration/locks/dependencies-v1.json",
                        lock_sha256=c.fingerprint(self.lock), resources=budgets,
                        timeouts=dict(job_seconds=2100, workload_seconds=1500, diagnostics_seconds=120,
                                      cleanup_seconds=180, upload_seconds=120, slack_seconds=180),
                        test_selection=c.test_ids(), execution_mode="runtime-plan")
        self.identity = dict(context=self.cfg["context"], api_endpoint="https://127.0.0.1:6443",
                             ca_sha256="d" * 64, kube_system_uid="11111111-2222-3333-4444-555555555555",
                             node_id="e" * 64, docker_context="ci-local", docker_endpoint="unix:///var/run/docker.sock")
        self.marker = dict(run_id=self.run, marker=self.cfg["ownership_marker"],
                           cluster_name=self.cfg["cluster_name"], state="READY", identity=deepcopy(self.identity))
        self.resources = dict(observed_at="2026-12-01T12:00:00Z", measurement_scope="host-native",
                              logical_cpus=4, host_memory_bytes=16 * 1024**3,
                              available_memory_bytes=10 * 1024**3, available_disk_bytes=12 * 1024**3,
                              docker_cpus=4, docker_memory_bytes=16 * 1024**3,
                              docker_available_memory_bytes=10 * 1024**3,
                              docker_available_disk_bytes=12 * 1024**3, docker_context="ci-local",
                              docker_endpoint="unix:///var/run/docker.sock", docker_daemon_id_sha256="9" * 64,
                              docker_os="linux", docker_architecture="amd64")

    def test_lock_artifact_type_cannot_bypass_integrity_method(self):
        self.lock["dependencies"][0]["artifact_type"] = "inventory"
        with self.assertRaises(c.Invalid):
            c.validate_lock(self.lock)

    def test_artifact_fifo_fails_without_blocking(self):
        import os
        directory = Path(self.cfg["artifacts"])
        directory.mkdir()
        os.mkfifo(directory / "pipe")
        with self.assertRaises(c.Invalid):
            c.read_artifact(directory, "pipe")

    def reject_config(self):
        with self.assertRaises(c.Invalid):
            c.validate_config(self.cfg, self.root)

    def evidence(self):
        directory = Path(self.cfg["artifacts"])
        directory.mkdir(exist_ok=True)
        (directory / "observed.txt").write_text("synthetic fixture output\n")
        data = (directory / "observed.txt").read_bytes()
        tests = [dict(test_id=id, expected_result="synthetic expected", actual_result="synthetic expected",
                      outcome="PASS", started_at="2026-12-01T12:00:00Z", finished_at="2026-12-01T12:00:01Z",
                      duration_ms=1000, assertions=[dict(expected="synthetic", observed="synthetic", passed=True)],
                      output_refs=["observed.txt"]) for id in c.test_ids()]
        return dict(schema_version="aegis.integration/v1", record_kind="fixture",
                    candidate_commit=self.cfg["candidate_commit"], candidate_tree=self.cfg["candidate_tree"],
                    harness_revision=self.cfg["harness_revision"], run_id=self.run, attempt=1,
                    environment=dict(os="linux", architecture="amd64", kernel="synthetic", runner_image="synthetic", docker_version="synthetic"),
                    lock_sha256=self.cfg["lock_sha256"], test_matrix_version="aegis.integration.matrix/v1",
                    configuration_sha256=c.fingerprint(self.cfg), cluster_config_sha256="f" * 64,
                    cluster_identity=deepcopy(self.identity), workflow_result="success",
                    source=dict(fetched_revision="sha1:" + "a" * 40, applied_revision="sha1:" + "a" * 40),
                    outcome="UNVERIFIED", tests=tests,
                    artifacts=[dict(path="observed.txt", bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), sanitized=True)],
                    resource_observations=[deepcopy(self.resources)],
                    cleanup=dict(outcome="PASS", attempted=True, verified_absent=True, observations=["observed.txt"], run_id=self.run, cluster_name=self.cfg["cluster_name"]))

    def reject_evidence(self, evidence):
        with self.assertRaises(c.Invalid):
            c.validate_evidence(evidence, self.cfg["artifacts"], self.cfg)

    def test_valid_config(self):
        c.validate_config(self.cfg, self.root)

    def test_hosted_requires_reviewed_main_candidate_and_network_profile(self):
        self.cfg['hosted_runtime'] = 'reviewed-main-v1'
        self.reject_config()
        self.cfg['m25_resource_contract'] = 'monitored-memory-v1'
        self.cfg['m26_network_profile'] = 'cilium-ingress-v1'
        self.cfg['resources']['min_memory_bytes'] = 2 * 1024**3
        self.reject_config()
        self.cfg['harness_revision'] = self.cfg['candidate_commit']
        self.reject_config()
        self.cfg['hosted_run_id'] = '123456'
        self.cfg['hosted_attempt'] = 2
        c.validate_config(self.cfg, self.root)

    def test_missing_and_unknown_fields(self):
        for key in tuple(self.cfg):
            cfg = deepcopy(self.cfg)
            del cfg[key]
            with self.subTest(key=key), self.assertRaises(c.Invalid):
                c.validate_config(cfg, self.root)
        self.cfg["surprise"] = True
        self.reject_config()

    def test_schema_platform_and_mode(self):
        for key, value in (("schema_version", "v2"), ("os", "darwin"), ("architecture", "arm64"), ("execution_mode", "execute")):
            cfg = deepcopy(self.cfg)
            cfg[key] = value
            with self.subTest(key=key), self.assertRaises(c.Invalid):
                c.validate_config(cfg, self.root)

    def test_candidate_sha_rejects_moving_abbreviated_or_invalid(self):
        for value in ("main", "refs/heads/main", "a" * 7, "A" * 40, "g" * 40):
            self.cfg["candidate_commit"] = value
            self.reject_config()

    def test_repository_exact_allowlist(self):
        for value in (c.REPOSITORY + "-evil", "https://evil.example/aegis", "https://user:password@github.com/nhatminh06/aegis"):
            self.cfg["repository"] = value
            self.reject_config()

    def test_protected_names_and_wrong_run(self):
        for value in ("aegis-dev", "home-k3s", "", "aegis-ci-" + "2" * 32):
            self.cfg["cluster_name"] = value
            self.reject_config()

    def test_context_and_ownership_format(self):
        for key, value in (("context", "kind-aegis-dev"), ("context", "home-k3s"), ("ownership_marker", "")):
            cfg = deepcopy(self.cfg)
            cfg[key] = value
            with self.assertRaises(c.Invalid):
                c.validate_config(cfg, self.root)

    def test_paths_reject_outside_and_traversal(self):
        for value in (str(self.root / "outside"), str(Path(self.cfg["run_dir"]) / ".." / "kubeconfig"), "relative", "/home/example/.kube/config"):
            self.cfg["kubeconfig"] = value
            self.reject_config()

    def test_unapproved_temporary_root(self):
        with self.assertRaises(c.Invalid):
            c.validate_config(self.cfg, Path("/home/example"))

    def test_symlink_parent_and_dangling_leaf(self):
        p = Path(self.cfg["kubeconfig"])
        p.symlink_to(self.root / "absent")
        self.reject_config()
        p.unlink()
        run = Path(self.cfg["run_dir"])
        run.rmdir()
        run.symlink_to(self.root / "elsewhere", target_is_directory=True)
        self.reject_config()

    def test_path_swap_rechecked_when_planning(self):
        c.validate_config(self.cfg, self.root)
        Path(self.cfg["kubeconfig"]).symlink_to(self.root / "outside")
        with self.assertRaises(c.Invalid):
            c.command(self.cfg, "kubectl", "inspect", self.root, self.marker, self.identity)

    def test_conflicting_budgets_and_timeout_sum(self):
        self.cfg["resources"]["reserve_disk_bytes"] += 1
        self.reject_config()
        self.cfg["resources"]["reserve_disk_bytes"] -= 1
        self.cfg["timeouts"]["slack_seconds"] += 1
        self.reject_config()

    def test_threshold_lowering_and_bool_rejected(self):
        for key, value in (("min_cpus", 3), ("min_memory_bytes", 9 * 1024**3), ("min_cpus", True), ("max_evidence_bytes", 21 * 1024**2)):
            cfg = deepcopy(self.cfg)
            cfg["resources"][key] = value
            with self.assertRaises(c.Invalid):
                c.validate_config(cfg, self.root)

    def test_duplicate_json_and_nonfinite_rejected(self):
        p = self.root / "bad.json"
        for value in ('{"x":1,"x":2}', '{"x":NaN}'):
            p.write_text(value)
            with self.assertRaises(c.Invalid):
                c.load_json(p)

    def test_unknown_schema_keyword_fails_closed(self):
        with self.assertRaises(c.Invalid):
            c.validate_schema({}, {"oneOf": []})

    def test_lock_inventory_allows_explicit_unresolved(self):
        c.validate_lock(self.lock)

    def test_runtime_lock_incomplete_rejected(self):
        with self.assertRaises(c.Invalid):
            c.validate_lock(self.lock, runtime=True)

    def test_required_dependency_cannot_be_removed_or_demoted(self):
        for removal in (True, False):
            lock = deepcopy(self.lock)
            if removal:
                lock["dependencies"] = [e for e in lock["dependencies"] if e["name"] != "node"]
            else:
                next(e for e in lock["dependencies"] if e["name"] == "node")["required"] = False
            with self.assertRaises(c.Invalid):
                c.validate_lock(lock)

    def test_duplicate_dependency_rejected(self):
        self.lock["dependencies"].append(deepcopy(self.lock["dependencies"][0]))
        with self.assertRaises(c.Invalid):
            c.validate_lock(self.lock)

    def test_tag_or_bad_digest_not_integrity(self):
        for digest in ("latest", "sha256:abc", "sha256:" + "G" * 64):
            self.lock["dependencies"][0]["digest"] = digest
            with self.assertRaises(c.Invalid):
                c.validate_lock(self.lock)

    def test_resolved_needs_integrity_and_trusted_source(self):
        for key, value in (("digest", None), ("evidence_sha256", None), ("verification_method", "unverified"), ("source", "https://github.com/evil/kind/"), ("verification_source", "https://api.github.com/repos/evil/kind/releases")):
            lock = deepcopy(self.lock)
            lock["dependencies"][0][key] = value
            with self.assertRaises(c.Invalid):
                c.validate_lock(lock)

    def test_image_index_requires_platform_digest(self):
        e = next(e for e in self.lock["dependencies"] if e["name"] == "aegis-api")
        e["platform_digest"] = None
        with self.assertRaises(c.Invalid):
            c.validate_lock(self.lock)

    def test_incompatible_required_lock_blocks_runtime(self):
        self.lock["dependencies"][0]["status"] = "INCOMPATIBLE"
        with self.assertRaises(c.Invalid):
            c.validate_lock(self.lock, runtime=True)

    def test_candidate_identity_correct_but_not_fetchability(self):
        facts = dict(repository=c.REPOSITORY, commit="a" * 40, tree="b" * 40, clean=True)
        self.assertEqual(c.validate_candidate(self.cfg, facts)["remote_fetchability"], "UNVERIFIED")

    def test_candidate_identity_mismatch_or_dirty(self):
        facts = dict(repository=c.REPOSITORY, commit="a" * 40, tree="b" * 40, clean=True)
        for key, value in (("repository", "https://example.com/a"), ("commit", "d" * 40), ("tree", "e" * 40), ("clean", False)):
            changed = dict(facts, **{key: value})
            with self.assertRaises(c.Invalid):
                c.validate_candidate(self.cfg, changed)

    def test_checkout_inspection_only_readonly_git(self):
        with patch.object(c.subprocess, "run") as run:
            run.side_effect = [type("Result", (), {"stdout": s})() for s in ("a" * 40, "b" * 40, "")]
            self.assertTrue(c.inspect_checkout("synthetic-checkout")["clean"])
            self.assertEqual([call.args[0][3:] for call in run.call_args_list], [["rev-parse", "HEAD"], ["rev-parse", "HEAD^{tree}"], ["status", "--porcelain"]])

    def test_flux_revision_correct(self):
        c.validate_revisions("a" * 40, "main@sha1:" + "a" * 40, "sha1:" + "a" * 40)

    def test_flux_wrong_applied_and_source(self):
        for source, applied in (("a", "b"), ("b", "a")):
            with self.assertRaises(c.Invalid):
                c.validate_revisions("a" * 40, "sha1:" + source * 40, "sha1:" + applied * 40)

    def test_flux_missing_malformed_moving_abbreviated(self):
        for value in (None, "", "main", "main@sha1:aaaaaaa", "a" * 40, "sha1:" + "A" * 40):
            with self.assertRaises(c.Invalid):
                c.revision_sha(value)

    def test_cluster_identity_and_ownership(self):
        self.assertTrue(c.validate_ownership(self.cfg, self.marker, self.identity, {"READY"}))

    def test_missing_marker_mismatched_run_or_state(self):
        for key, value in (("marker", "missing"), ("run_id", "2" * 32), ("state", "DELETED"), ("cluster_name", "aegis-dev")):
            marker = dict(self.marker, **{key: value})
            with self.assertRaises(c.Invalid):
                c.validate_ownership(self.cfg, marker, self.identity, {"READY"})

    def test_cluster_identity_each_field_must_match(self):
        for key in self.identity:
            changed = dict(self.identity, **{key: "mismatch"})
            with self.subTest(key=key), self.assertRaises(c.Invalid):
                c.validate_ownership(self.cfg, self.marker, changed, {"READY"})

    def test_ambiguous_docker_context(self):
        self.cfg["docker_context"] = "default"
        self.reject_config()

    def test_kubectl_vector_explicit_context_and_no_execution(self):
        with patch.object(c.subprocess, "run", side_effect=AssertionError("no command execution")):
            plan = c.command(self.cfg, "kubectl", "inspect", self.root, self.marker, self.identity)
        self.assertEqual(plan["argv"][1:5], ["--kubeconfig", self.cfg["kubeconfig"], "--context", self.cfg["context"]])

    def test_kind_create_and_delete_vectors(self):
        marker = dict(self.marker, state="CONFIGURED", identity=None)
        plan = c.command(self.cfg, "kind", "create", self.root, marker)
        self.assertIn(self.cfg["cluster_name"], plan["argv"])
        self.assertIn(self.cfg["kind_config"], plan["argv"])
        self.assertEqual(plan["environment"]["DOCKER_CONTEXT"], "ci-local")
        marker = dict(self.marker, state="TEARDOWN_REQUESTED")
        self.assertIn(self.cfg["cluster_name"], c.command(self.cfg, "kind", "delete", self.root, marker, self.identity)["argv"])

    def test_command_overrides_and_unsupported_operations(self):
        for options in ({"extra": ["--server=https://evil"]}, {"environment": {"KUBECONFIG": "elsewhere"}}):
            with self.assertRaises(c.Invalid):
                c.command(self.cfg, "kubectl", "inspect", self.root, self.marker, self.identity, **options)
        with self.assertRaises(c.Invalid):
            c.command(self.cfg, "kubectl", "delete-all", self.root, self.marker, self.identity)

    def test_unsafe_cleanup_and_no_ownership(self):
        with self.assertRaises(c.Invalid):
            c.command(self.cfg, "kind", "delete", self.root)
        with self.assertRaises(c.Invalid):
            c.command(self.cfg, "kind", "delete", self.root, self.marker, self.identity)

    def test_resources_exact_thresholds(self):
        c.validate_resources(self.resources, self.cfg["resources"], NOW)

    def test_resources_below_each_floor(self):
        for key, value in (("logical_cpus", 3), ("docker_cpus", 3), ("available_memory_bytes", 9 * 1024**3), ("docker_available_memory_bytes", 9 * 1024**3), ("available_disk_bytes", 12 * 1024**3 - 1), ("docker_available_disk_bytes", 12 * 1024**3 - 1)):
            with self.subTest(key=key), self.assertRaises(c.Invalid):
                c.validate_resources(dict(self.resources, **{key: value}), self.cfg["resources"], NOW)

    def test_resource_unknown_capacity_or_units(self):
        for key, value in (("docker_memory_bytes", None), ("available_memory_bytes", "10GiB"), ("logical_cpus", True)):
            with self.assertRaises(c.Invalid):
                c.validate_resources(dict(self.resources, **{key: value}), self.cfg["resources"], NOW)
        obs = dict(self.resources)
        del obs["docker_cpus"]
        with self.assertRaises(c.Invalid):
            c.validate_resources(obs, self.cfg["resources"], NOW)

    def test_resource_stale_and_future_observations(self):
        for value in ("2026-12-01T11:58:59Z", "2026-12-01T12:00:06Z", "bad"):
            with self.assertRaises(c.Invalid):
                c.validate_resources(dict(self.resources, observed_at=value), self.cfg["resources"], NOW)

    def test_resource_impossible_capacity(self):
        with self.assertRaises(c.Invalid):
            c.validate_resources(dict(self.resources, host_memory_bytes=1), self.cfg["resources"], NOW)

    def test_runtime_admission_never_bypasses_lock(self):
        with self.assertRaises(c.Invalid):
            c.runtime_admission(self.cfg, self.lock, self.resources, self.root, NOW)
        self.cfg["lock_sha256"] = "0" * 64
        with self.assertRaises(c.Invalid):
            c.runtime_admission(self.cfg, self.lock, self.resources, self.root, NOW)

    def test_evidence_synthetic_fixture_never_qualifies(self):
        e = self.evidence()
        self.assertFalse(c.validate_evidence(e, self.cfg["artifacts"], self.cfg))
        e["outcome"] = "PASS"
        self.reject_evidence(e)

    def test_evidence_requires_assertions_and_output(self):
        for key in ("assertions", "output_refs"):
            e = self.evidence()
            e["tests"][0][key] = []
            self.reject_evidence(e)

    def test_evidence_unexecuted_cannot_pass(self):
        e = self.evidence()
        e["tests"][0].update(started_at=None, finished_at=None, duration_ms=None)
        self.reject_evidence(e)

    def test_evidence_duplicate_or_missing_required_cases(self):
        e = self.evidence()
        e["tests"].append(deepcopy(e["tests"][0]))
        self.reject_evidence(e)
        e = self.evidence()
        e["tests"].pop()
        self.reject_evidence(e)

    def test_evidence_timestamps_and_negative_duration(self):
        for updates in ({"duration_ms": -1}, {"finished_at": "2026-12-01T11:59:59Z"}, {"duration_ms": 999999}, {"started_at": "invalid"}):
            e = self.evidence()
            e["tests"][0].update(updates)
            self.reject_evidence(e)

    def test_evidence_identity_and_false_assertion(self):
        for key in ("candidate_commit", "candidate_tree", "harness_revision", "lock_sha256", "run_id"):
            e = self.evidence()
            e[key] = "f" * len(e[key])
            self.reject_evidence(e)
        e = self.evidence()
        e["tests"][0]["assertions"][0]["observed"] = "wrong"
        self.reject_evidence(e)

    def test_evidence_artifact_integrity_and_references(self):
        for key, value in (("sha256", "bad"), ("sha256", "0" * 64), ("path", "../outside"), ("path", "/etc/passwd"), ("sanitized", False), ("bytes", 100000)):
            e = self.evidence()
            e["artifacts"][0][key] = value
            self.reject_evidence(e)

    def test_evidence_missing_or_symlink_artifact(self):
        e = self.evidence()
        p = Path(self.cfg["artifacts"]) / "observed.txt"
        p.unlink()
        self.reject_evidence(e)
        p.symlink_to(self.root / "absent")
        self.reject_evidence(e)

    def test_evidence_overall_false_pass_and_cleanup(self):
        e = self.evidence()
        # Synthetic data in memory only: exercise runtime-shaped validation.
        e.update(record_kind="runtime", outcome="PASS")
        self.assertTrue(c.validate_evidence(e, self.cfg["artifacts"], self.cfg))
        for cleanup in (dict(e["cleanup"], outcome="UNVERIFIED", verified_absent=False, observations=[]), dict(e["cleanup"], attempted=False), dict(e["cleanup"], run_id="2" * 32)):
            changed = deepcopy(e)
            changed["cleanup"] = cleanup
            self.reject_evidence(changed)
        e["tests"][0].update(outcome="NOT_RUN", started_at=None, finished_at=None, duration_ms=None, actual_result=None)
        self.reject_evidence(e)

    def test_evidence_unknown_field_and_outcome(self):
        e = self.evidence()
        e["outcome"] = "SKIP"
        self.reject_evidence(e)
        e = self.evidence()
        e["credential"] = "synthetic forbidden field"
        self.reject_evidence(e)

    def test_artifact_reader_rejects_symlink_directory(self):
        target = self.root / "target"
        target.mkdir()
        (target / "output").write_text("synthetic")
        (self.root / "link").symlink_to(target, target_is_directory=True)
        with self.assertRaises(c.Invalid):
            c.read_artifact(self.root, "link/output")

    def test_evidence_directory_cannot_be_redirected(self):
        with self.assertRaises(c.Invalid):
            c.validate_evidence(self.evidence(), str(self.root / "elsewhere"), self.cfg)

    def test_evidence_missing_cleanup_artifact(self):
        e = self.evidence()
        e.update(record_kind="runtime", outcome="PASS")
        e["cleanup"]["observations"] = ["missing.txt"]
        self.reject_evidence(e)

    def test_evidence_source_and_workflow_must_qualify(self):
        for change in ("source", "workflow", "cluster", "resource"):
            e = self.evidence()
            e.update(record_kind="runtime", outcome="PASS")
            if change == "source":
                e["source"]["applied_revision"] = "sha1:" + "b" * 40
            elif change == "workflow":
                e["workflow_result"] = "cancelled"
            elif change == "cluster":
                e["cluster_identity"] = None
            else:
                e["resource_observations"][0]["available_memory_bytes"] = 9 * 1024**3
            self.reject_evidence(e)


if __name__ == "__main__":
    unittest.main()
