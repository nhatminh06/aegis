"""Negative controls use in-memory text or temporary files, never tracked edits."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    'correctness', Path(__file__).resolve().parents[1] / 'verify-correctness.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class CorrectnessTests(unittest.TestCase):
    def test_canonical_and_old_urls(self):
        self.assertEqual(check.reference_errors('README.md', check.CANONICAL), [])
        for url in ('https://github.com/nhatminh06/aeigs',
                    'https://raw.githubusercontent.com/nhatminh06/aeigs/main/a',
                    'https://nhatminh06.github.io/aeigs/'):
            with self.subTest(url=url):
                self.assertTrue(check.reference_errors('README.md', url))

    def test_historical_exception_is_narrow(self):
        url = 'https://github.com/nhatminh06/aeigs.git'
        self.assertEqual(check.reference_errors(next(iter(check.HISTORICAL)), url), [])
        self.assertTrue(check.reference_errors('docs/decisions/0012-test.md', url))

    def test_wrong_flux_source(self):
        document = 'kind: GitRepository\nspec:\n  url: https://github.com/other/repo.git\n'
        self.assertTrue(check.reference_errors('clusters/test/source.yaml', document))
        self.assertEqual(check.reference_errors('clusters/test/source.yaml',
                         document.replace('https://github.com/other/repo.git', check.CANONICAL)), [])

    def test_checkout_and_permission_regressions(self):
        workflow = ('permissions:\n  contents: read\njobs:\n  check:\n    steps:\n'
                    '      - uses: actions/checkout@' + 'a' * 40 + '\n'
                    '        with:\n          persist-credentials: false\n')
        self.assertEqual(check.workflow_errors(workflow), [])
        self.assertTrue(check.workflow_errors(workflow.replace('false', 'true')))
        named = workflow.replace('- uses:', '- name: Checkout\n        uses:')
        self.assertEqual(check.workflow_errors(named), [])
        self.assertTrue(check.workflow_errors(named.replace('false', 'true')))
        self.assertTrue(check.workflow_errors(workflow.replace('permissions:', 'other:')))
        self.assertTrue(check.workflow_errors(workflow.replace('contents: read', 'contents: write')))
        self.assertTrue(check.workflow_errors(workflow.replace('a' * 40, 'v7')))
        # A later checkout must not borrow an earlier step's setting.
        self.assertTrue(check.workflow_errors(workflow + '      - uses: actions/checkout@' + 'b' * 40 + '\n'))

    def test_broken_markdown_and_html_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'exists.md').write_text('# Section\n')
            self.assertEqual(check.local_link_errors(root, 'README.md', '[ok](exists.md#section)'), [])
            self.assertTrue(check.local_link_errors(root, 'README.md', '[bad](missing.md)'))
            self.assertTrue(check.local_link_errors(root, 'README.md', '[bad](exists.md#missing)'))
            self.assertTrue(check.local_link_errors(root, 'index.html', '<img src="missing.png">'))
            self.assertEqual(check.local_link_errors(root, 'README.md', '[remote](https://example.com/a)'), [])


if __name__ == '__main__':
    unittest.main()
