"""Deterministic offline regressions; all runtime-shaped records below are synthetic."""
from copy import deepcopy
import unittest

from integration.harness import contracts as c
from integration.tests import test_contracts as fixtures
from integration.tests.test_contracts import NOW

class ReadinessTest(unittest.TestCase):
    def setUp(self):
        f = fixtures.ContractsTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.lock = f.lock
        self.cfg = f.cfg
        self.obs = f.resources

    def entry(self, name):
        return next(e for e in self.lock["dependencies"] if e["name"] == name)

    def reject_dependency(self, profile="M2.2"):
        with self.assertRaises(c.Invalid):
            c.admit_dependencies(self.lock, profile)

    def lifecycle(self):
        self.cfg["test_selection"] = list(c.LIFECYCLE_TESTS)
        e = self.f.evidence()
        e.pop("source")
        e.update(schema_version="aegis.integration.lifecycle/v1", profile="M2.2",
                 test_matrix_version="aegis.integration.lifecycle.matrix/v1",
                 record_kind="runtime", outcome="PASS", reason_code="synthetic_only",
                 started_at="2026-12-01T12:00:00Z", finished_at="2026-12-01T12:00:05Z")
        e["tests"] = e["tests"][:3]
        for test, name in zip(e["tests"], c.LIFECYCLE_TESTS):
            test["test_id"] = name
        e["lifecycle_transitions"] = [dict(state=s, observed_at=f"2026-12-01T12:00:0{n}Z", output_refs=["observed.txt"])
                                      for n, s in enumerate(["CONFIGURED", "CREATED", "READY", "TEARDOWN_REQUESTED", "DELETED"])]
        e["resource_samples"] = [dict(phase=s, observed_at=f"2026-12-01T12:00:0{n}Z", incremental_memory_bytes=1024,
                                     incremental_disk_bytes=1024, available_memory_bytes=5 * 1024**3,
                                     available_disk_bytes=5 * 1024**3, method="synthetic", cpu_time_ms=0, sample_interval_ms=1000, filesystem_id_sha256="8" * 64, output_refs=["observed.txt"])
                                 for n, s in zip([0, 2, 4], ["start", "peak", "end"])]
        e["cleanup"].update(started_at="2026-12-01T12:00:03Z", finished_at="2026-12-01T12:00:04Z",
                            deadline_seconds=180, residual_resources=[], daemon_reachable=True,
                            node_absent=True, api_listener_closed=True, scratch_removed=True)
        return e

    def reject_lifecycle(self, e):
        with self.assertRaises(c.Invalid):
            c.validate_evidence(e, self.cfg["artifacts"], self.cfg, profile="M2.2")

    def test_profile_closures(self):
        self.assertEqual(set(c.dependency_profiles()), set(c.PROFILE_DEPS))
        self.assertEqual(c.PROFILE_DEPS["M2.2"], {"kind", "node", "kubectl"})
        self.assertNotIn("flux-helm", c.PROFILE_DEPS["M2.4"])
        self.assertIn("git-fixture", c.PROFILE_DEPS["M2.4"])
        self.assertNotIn("kyverno-migration", c.PROFILE_DEPS["M2.5"])
        self.assertIn("cosign", c.PROFILE_DEPS["M2.5"])

    def test_lifecycle_and_application_pins_admitted_with_unresolved_future(self):
        self.assertEqual(c.admit_dependencies(self.lock, "M2.2")["profile"], "M2.2")
        self.assertEqual(c.admit_dependencies(self.lock, "M2.3")["profile"], "M2.3")
        self.assertEqual(c.admit_dependencies(self.lock, "M2.4")["profile"], "M2.4")
        self.assertEqual(c.admit_dependencies(self.lock, "M2.5")["profile"], "M2.5")
        self.assertEqual(self.entry("composition-inventory")["status"], "RESOLVED")

    def test_unresolved_future_never_admits_own_milestone(self):
        for profile in ("M2.6", "M2.8"):
            with self.subTest(profile=profile):
                self.reject_dependency(profile)

    def test_unknown_dependency_profile(self):
        for profile in ("M2.1", "M2.7", "latest", "m2.2", "", None):
            self.reject_dependency(profile)

    def test_missing_each_lifecycle_dependency(self):
        original = deepcopy(self.lock)
        for name in c.LIFECYCLE_DEPS:
            self.lock = deepcopy(original)
            self.lock["dependencies"] = [e for e in self.lock["dependencies"] if e["name"] != name]
            self.reject_dependency()

    def test_lifecycle_unresolved_and_incompatible(self):
        for status in ("UNRESOLVED", "DEFERRED", "INCOMPATIBLE"):
            self.entry("node")["status"] = status
            self.reject_dependency()

    def test_profile_demotion(self):
        self.entry("node")["required_profiles"] = []
        self.reject_dependency()

    def test_incompatible_version(self):
        self.entry("node")["version"] = "1.37.0"
        self.reject_dependency()

    def test_incompatible_architecture(self):
        self.entry("node")["architecture"] = "arm64"
        self.reject_dependency()

    def test_tag_only_dependency(self):
        self.entry("node")["digest"] = None
        self.reject_dependency()

    def test_index_platform_digest_mismatch(self):
        self.entry("node")["platform_digest"] = "sha256:" + "f" * 64
        self.reject_dependency()

    def test_oci_index_cannot_be_declared_platform_manifest(self):
        e = self.entry("node")
        e.update(artifact_type="image-manifest", platform_digest=e["digest"])
        self.reject_dependency()

    def test_metadata_byte_hash_and_path(self):
        original = deepcopy(self.entry("node"))
        for key, value in (("evidence_sha256", "0" * 64), ("metadata_file", "../outside"), ("retrieved_at", None)):
            self.entry("node").update(original)
            self.entry("node")[key] = value
            self.reject_dependency()

    def test_incomplete_transitive_dependencies(self):
        self.lock["dependencies"] = [e for e in self.lock["dependencies"] if e["name"] != "kyverno-init"]
        self.reject_dependency("M2.5")

    def test_incomplete_composition_inventory(self):
        inventory = c.load_json(c.ROOT / "composition/inventory-v1.json")
        inventory['unresolved_dynamic']['M2.3']=['unresolved fixture']
        inventory['fingerprint']=c.fingerprint({k:v for k,v in inventory.items() if k!='fingerprint'})
        with self.assertRaisesRegex(c.Invalid, "dynamic image closure"):
            c.validate_composition(inventory, self.lock, "M2.3")

    def test_later_dynamic_closures_remain_blocked(self):
        inventory=c.load_json(c.ROOT/'composition/inventory-v1.json')
        for profile in ('M2.6','M2.8'):
            with self.subTest(profile=profile),self.assertRaisesRegex(c.Invalid,'dynamic image closure'):
                c.validate_composition(inventory,self.lock,profile)

    def test_inventory_fingerprint_tampering(self):
        inventory = c.load_json(c.ROOT / "composition/inventory-v1.json")
        inventory["images"].pop()
        with self.assertRaisesRegex(c.Invalid, "fingerprint"):
            c.validate_composition(inventory, self.lock, "M2.5")

    def test_missing_image_lock_and_tag_only_inventory(self):
        inventory = c.load_json(c.ROOT / "composition/inventory-v1.json")
        inventory["unresolved_dynamic"]["M2.3"] = []
        required = {e["name"] for e in self.lock["dependencies"] if e["name"] in c.PROFILE_DEPS["M2.3"] and e["artifact_type"] in {"image-index", "image-manifest"}}
        inventory["images"] = [dict(dependency=name, image="synthetic@" + self.entry(name)["digest"], profiles=["M2.3"], locations=["synthetic"])
                               for name in sorted(required)]
        self.entry("network-probe")["status"] = "RESOLVED"
        def rehash():
            inventory["fingerprint"] = c.fingerprint({k: v for k, v in inventory.items() if k != "fingerprint"})
            self.entry("composition-inventory")["digest"] = "sha256:" + inventory["fingerprint"]
        rehash()
        c.validate_composition(inventory, self.lock, "M2.3")
        inventory["images"].append(dict(dependency="missing", image="example:tag", profiles=["M2.3"], locations=["synthetic"]))
        rehash()
        with self.assertRaisesRegex(c.Invalid, "missing transitive"):
            c.validate_composition(inventory, self.lock, "M2.3")
        inventory["images"].pop()
        inventory["images"][0]["image"] = "example:tag"
        rehash()
        with self.assertRaisesRegex(c.Invalid, "tag-only"):
            c.validate_composition(inventory, self.lock, "M2.3")
        inventory["images"].pop()
        rehash()
        with self.assertRaisesRegex(c.Invalid, "missing required images"):
            c.validate_composition(inventory, self.lock, "M2.3")

    def test_lifecycle_admission_scope(self):
        self.cfg["test_selection"] = list(c.LIFECYCLE_TESTS)
        self.assertEqual(c.lifecycle_admission(self.cfg, self.lock, self.obs, self.f.root, NOW)["profile"], "M2.2")
        with self.assertRaises(c.Invalid):
            c.runtime_admission(self.cfg, self.lock, self.obs, self.f.root, NOW)

    def test_lifecycle_profile_cannot_admit_full_test_selection(self):
        with self.assertRaises(c.Invalid):
            c.lifecycle_admission(self.cfg, self.lock, self.obs, self.f.root, NOW)

    def test_missing_resource_identity_observations(self):
        for key in ("docker_context", "docker_endpoint", "docker_daemon_id_sha256", "docker_os", "docker_architecture"):
            observation = deepcopy(self.obs)
            del observation[key]
            with self.subTest(key=key), self.assertRaises(c.Invalid):
                c.validate_resources(observation, self.cfg["resources"], NOW, self.cfg)

    def test_incorrect_docker_daemon_identity(self):
        for key, value in (("docker_context", "elsewhere"), ("docker_daemon_id_sha256", "0" * 64)):
            observation = dict(self.obs, **{key: value})
            with self.assertRaises(c.Invalid):
                c.validate_resources(observation, self.cfg["resources"], NOW, self.cfg)

    def test_lifecycle_insufficient_available_memory(self):
        self.cfg["test_selection"] = list(c.LIFECYCLE_TESTS)
        self.obs["available_memory_bytes"] = 10 * 1024**3 - 1
        with self.assertRaisesRegex(c.Invalid, "available memory"):
            c.lifecycle_admission(self.cfg, self.lock, self.obs, self.f.root, NOW)

    def test_complete_synthetic_lifecycle_contract(self):
        self.assertTrue(c.validate_evidence(self.lifecycle(), self.cfg["artifacts"], self.cfg, profile="M2.2"))

    def test_missing_lifecycle_fields(self):
        original = self.lifecycle()
        for key in ("started_at", "finished_at", "lifecycle_transitions", "resource_samples", "reason_code", "cleanup", "lock_sha256"):
            e = deepcopy(original)
            del e[key]
            self.reject_lifecycle(e)

    def test_incomplete_lifecycle_transitions(self):
        e = self.lifecycle()
        e["lifecycle_transitions"].pop()
        self.reject_lifecycle(e)

    def test_missing_resource_samples(self):
        e = self.lifecycle()
        e["resource_samples"].pop()
        self.reject_lifecycle(e)

    def test_missing_cleanup_observations(self):
        e = self.lifecycle()
        e["cleanup"]["observations"] = []
        self.reject_lifecycle(e)

    def test_cleanup_requires_positive_absence_and_live_daemon(self):
        original = self.lifecycle()
        for key in ("daemon_reachable", "node_absent", "api_listener_closed", "scratch_removed"):
            e = deepcopy(original)
            e["cleanup"][key] = False
            self.reject_lifecycle(e)

    def test_cleanup_residuals_block_pass(self):
        e = self.lifecycle()
        e["cleanup"]["residual_resources"] = ["synthetic-owned-node"]
        self.reject_lifecycle(e)

    def test_lifecycle_times_and_artifact_refs(self):
        original = self.lifecycle()
        for change in ("finish", "sample", "transition", "cleanup"):
            e = deepcopy(original)
            if change == "finish":
                e["finished_at"] = None
            elif change == "sample":
                e["resource_samples"][0]["output_refs"] = ["missing.txt"]
            elif change == "transition":
                e["lifecycle_transitions"][1]["observed_at"] = "2026-12-01T11:59:59Z"
            else:
                e["cleanup"]["finished_at"] = None
            self.reject_lifecycle(e)

    def test_lifecycle_wrong_docker_identity(self):
        e = self.lifecycle()
        e["cluster_identity"]["docker_context"] = "another"
        self.reject_lifecycle(e)

    def test_lifecycle_contradictory_pass(self):
        e = self.lifecycle()
        e["tests"][0]["outcome"] = "FAIL"
        self.reject_lifecycle(e)

    def test_lifecycle_resource_ceiling(self):
        e = self.lifecycle()
        e["resource_samples"][1]["incremental_disk_bytes"] = 10 * 1024**3
        self.reject_lifecycle(e)

    def test_failure_and_incomplete_lifecycle_representable(self):
        original = self.lifecycle()
        for outcome in ("FAIL", "BLOCKED", "NOT_RUN", "UNVERIFIED"):
            e = deepcopy(original)
            e.update(outcome=outcome, started_at=None, finished_at=None, lifecycle_transitions=[], resource_samples=[])
            e["cleanup"].update(outcome="NOT_RUN", attempted=False, verified_absent=False, observations=[], started_at=None, finished_at=None,
                                  daemon_reachable=False, node_absent=False, api_listener_closed=False, scratch_removed=False)
            for case in e["tests"]:
                case.update(outcome="NOT_RUN", actual_result=None, started_at=None, finished_at=None, duration_ms=None, assertions=[], output_refs=[])
            if outcome == "FAIL":
                e["started_at"] = "2026-12-01T12:00:00Z"
            self.assertFalse(c.validate_evidence(e, self.cfg["artifacts"], self.cfg, profile="M2.2"))

    def test_lifecycle_evidence_never_qualifies_full_integration(self):
        e = self.lifecycle()
        with self.assertRaises(c.Invalid):
            c.validate_evidence(e, self.cfg["artifacts"], self.cfg)
