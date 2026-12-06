"""Hosted status never publishes raw failure messages."""
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from integration.harness import hosted, lifecycle
from integration.harness.runtime import write_private


class HostedStatusTest(unittest.TestCase):
    def test_docker_platform_inspection_compatibility(self):
        self.assertFalse(lifecycle.supports_platform_image_inspect('28.0.4'))
        self.assertTrue(lifecycle.supports_platform_image_inspect('28.1.0'))
        self.assertTrue(lifecycle.supports_platform_image_inspect('29.10.0'))

    def test_failure_status_omits_message(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            write_private(directory/'input.json', dict(run_id='a'*32,
                          candidate_commit='b'*40, candidate_tree='c'*40,
                          harness_revision='b'*40))
            write_private(directory/'run.json', dict(execution=dict(failure_detail=dict(
                          category='Invalid', operation='node-pull',
                          source='integration/harness/lifecycle.py:336',
                          exit_code=1, message='private token'))))
            hosted.status(SimpleNamespace(record=directory/'private.json', output=directory/'public'))
            result = json.loads((directory/'public/status.json').read_text())
            self.assertEqual(result['failure']['operation'], 'node-pull')
            self.assertNotIn('private token', json.dumps(result))
