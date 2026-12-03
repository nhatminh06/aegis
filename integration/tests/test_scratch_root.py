"""Synthetic path regression tests; no cluster, Docker, network or personal files."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integration.harness import contracts as c
from integration.tests import test_contracts as fixtures


class ScratchRootTest(unittest.TestCase):
    def setUp(self):
        f = fixtures.ContractsTest()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.home = f.root / "account"
        self.root = self.home / ".cache/aegis-integration-runs"
        self.root.mkdir(parents=True, mode=0o700)
        self.directory = self.root / f.run
        self.directory.mkdir(mode=0o700)
        self.cfg = deepcopy(f.cfg)
        self.cfg.update(run_dir=str(self.directory), kubeconfig=str(self.directory / "kubeconfig"),
                        artifacts=str(self.directory / "artifacts"), kind_config=str(self.directory / "kind.yaml"))
        account = patch.object(c.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(self.home)))
        account.start()
        self.addCleanup(account.stop)

    def reject(self):
        with self.assertRaises(c.Invalid):
            c.validate_config(self.cfg, self.root)

    def test_owned_dedicated_cache_root(self):
        c.validate_config(self.cfg, self.root)
        marker = dict(self.f.marker, state="CONFIGURED", identity=None)
        with patch.object(c.subprocess, "run", side_effect=AssertionError("offline only")):
            plan = c.command(self.cfg, "kind", "create", self.root, marker)
        self.assertIn(str(self.directory / "kubeconfig"), plan["argv"])
        self.assertEqual(plan["environment"]["DOCKER_CONTEXT"], self.cfg["docker_context"])

    def test_cache_root_wrong_permissions(self):
        for mode in (0o755, 0o770, 0o777):
            self.root.chmod(mode)
            self.reject()

    def test_cache_root_wrong_owner(self):
        # Change only the validator's expected UID, never filesystem ownership.
        with patch.object(c.os, "getuid", return_value=self.root.stat().st_uid + 1):
            self.reject()

    def test_cache_root_symlink(self):
        self.directory.rmdir()
        self.root.rmdir()
        self.root.symlink_to(self.f.root, target_is_directory=True)
        self.reject()

    def test_cache_parent_symlink(self):
        cache = self.home / ".cache"
        cache.rename(self.home / "real-cache")
        cache.symlink_to(self.home / "real-cache", target_is_directory=True)
        self.reject()

    def test_cache_missing_root(self):
        self.directory.rmdir()
        self.root.rmdir()
        self.reject()

    def test_run_leaf_symlink_and_traversal(self):
        self.cfg["kubeconfig"] = str(self.directory / ".." / "kubeconfig")
        self.reject()
        self.cfg["kubeconfig"] = str(self.directory / "kubeconfig")
        Path(self.cfg["kubeconfig"]).symlink_to(self.f.root / "absent")
        self.reject()

    def test_cache_extension_does_not_trust_home_environment(self):
        # An arbitrary HOME cannot redirect the account-derived approved root.
        with patch.dict(c.os.environ, {"HOME": str(self.f.root / "unapproved")}):
            c.validate_config(self.cfg, self.root)

    def test_run_directory_escape_and_default_context(self):
        self.cfg["run_dir"] = str(self.f.root)
        self.reject()
        self.cfg["run_dir"] = str(self.directory)
        self.cfg["docker_context"] = "default"
        self.reject()
