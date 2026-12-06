"""Public evidence is a bounded projection, never a raw runtime archive."""
import hashlib
import gzip
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from integration.harness import contracts as c, evidence as e
from integration.harness.runtime import write_private


class PublicEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.archive = self.root/'public.tar.gz'
        self.summary = dict(schema_version='aegis.integration.public-summary/v1',
                            qualification='historical-local-M2.6', outcome='PASS',
                            run_id='1'*32, candidate_commit='a'*40, candidate_tree='b'*40,
                            harness_revision='c'*40, candidate_sha256='d'*64,
                            lock_sha256='e'*64, cases={name:'PASS' for name in e.m26.CASES},
                            admission_pass=11, signature_pass=9, git_revisions=['a'*40,'b'*40,'c'*40],
                            drift_correction_ms=1, rollback_recovery_ms=1,
                            policy_realization_ms=1, connectivity_restoration_ms=1,
                            isolation_restoration_ms=1, sampled_memory_peak_bytes=1,
                            sampled_disk_peak_bytes=1, command_receipt_count=1,
                            cleanup_verified=True, independent_absence=True)
        self.receipt = dict(operation='m26-http', started_at='2026-12-06T00:00:00Z',
                            finished_at='2026-12-06T00:00:01Z', duration_ms=1000,
                            exit_code=0, timed_out=False, truncated=False, interrupted=False,
                            argv=['Authorization: Bearer synthetic-secret', '/home/synthetic/private'])

    def make_archive(self):
        raw = json.dumps({'execution':{'commands':[self.receipt]}}).encode()
        with patch.object(e, 'summary', return_value=self.summary), patch.object(e, 'read_private', return_value=raw):
            e.export(self.root, self.archive)

    def repack(self, change):
        with tarfile.open(self.archive, 'r:gz') as tar:
            files = {name:tar.extractfile(name).read() for name in e.FILES}
        change(files)
        with tarfile.open(self.archive, 'w:gz') as tar:
            for name, raw in files.items():
                info = tarfile.TarInfo(name); info.size = len(raw); info.mode = 0o600
                tar.addfile(info, io.BytesIO(raw))

    def test_allowlist_strips_sensitive_argv_and_extracts(self):
        self.make_archive()
        expanded = gzip.decompress(self.archive.read_bytes())
        self.assertNotIn(b'synthetic-secret', expanded)
        self.assertNotIn(b'/home/synthetic', expanded)
        result = e.verify_archive(self.archive, self.root/'extracted')
        self.assertEqual(result['command_receipt_count'], 1)
        self.assertEqual(json.loads((self.root/'extracted/commands.json').read_text())[0]['operation'], 'm26-http')

    def test_rejects_rehashed_sensitive_field(self):
        self.make_archive()
        def inject(files):
            value = json.loads(files['summary.json']); value['token'] = 'synthetic-secret'
            files['summary.json'] = e.encoded(value)
            files['artifacts.json'] = e.encoded(dict(files=[dict(path=name, bytes=len(files[name]),
                sha256=hashlib.sha256(files[name]).hexdigest()) for name in ('summary.json','commands.json')]))
            files['artifacts.sha256'] = (hashlib.sha256(files['artifacts.json']).hexdigest()+'\n').encode()
        self.repack(inject)
        with self.assertRaisesRegex(c.Invalid, 'public summary invalid'):
            e.verify_archive(self.archive)

    def test_rejects_hash_length_missing_and_unsafe_member(self):
        for change, category in (
            (lambda f: f.__setitem__('summary.json', f['summary.json'][:-1]), 'noncanonical public JSON'),
            (lambda f: f.__setitem__('artifacts.sha256', b'0'*64+b'\n'), 'public artifact index checksum'),
            (lambda f: f.pop('commands.json'), 'unsafe archive member'),
            (lambda f: f.__setitem__('../secret', f.pop('summary.json')), 'unsafe archive member'),
            (lambda f: f.__setitem__('extra', b'x' * (2*1024**2+1)), 'unsafe archive trailing data')):
            self.archive.unlink(missing_ok=True); self.make_archive(); self.repack(change)
            with self.subTest(category=category), self.assertRaisesRegex(c.Invalid, category):
                e.verify_archive(self.archive)

    def test_rejects_expanded_pax_header(self):
        with tarfile.open(self.archive, 'w:gz') as tar:
            item = tarfile.TarInfo('././@PaxHeader')
            item.type = tarfile.XGLTYPE
            item.size = e.MAX_EXPANDED + 1
            tar.addfile(item, io.BytesIO(b'x' * item.size))
        with self.assertRaisesRegex(c.Invalid, 'archive expanded overflow'):
            e.verify_archive(self.archive)

    def test_rejects_appended_gzip_member(self):
        self.make_archive()
        with self.archive.open('ab') as stream:
            stream.write(gzip.compress(b'synthetic-private-trailer'))
        with self.assertRaisesRegex(c.Invalid, 'unsafe archive trailing data'):
            e.verify_archive(self.archive)

    def test_rejects_hidden_header_metadata(self):
        self.make_archive()
        with tarfile.open(self.archive, 'r:gz') as tar:
            files = {name:tar.extractfile(name).read() for name in e.FILES}
        with tarfile.open(self.archive, 'w:gz') as tar:
            for name, raw in files.items():
                item = tarfile.TarInfo(name); item.size = len(raw); item.mode = 0o600
                if name == 'summary.json':item.uname = 'synthetic-secret'
                tar.addfile(item, io.BytesIO(raw))
        with self.assertRaisesRegex(c.Invalid, 'unsafe archive metadata'):
            e.verify_archive(self.archive)

    def test_rejects_cross_run_flux_observations(self):
        config = dict(m26_network_profile='cilium-ingress-v1', run_id='1'*32,
                      lock_sha256=c.fingerprint(c.load_json(c.ROOT/'locks/dependencies-v1.json')))
        values = {'input.json':config, 'run.json':{'execution':{'commands':[]}},
                  'flux-observations.json':dict(run_id='2'*32, profile='M2.4', phase='formal')}
        def read(path):
            return json.dumps(values[path.name]).encode()
        with patch.object(e, 'read_private', side_effect=read), \
             patch.object(e.c, 'admit_dependencies'), \
             patch.object(e, 'validate_private_bundle'), \
             patch.object(e.l, 'validate_execution_evidence', return_value=True):
            with self.assertRaisesRegex(c.Invalid, 'Flux observation identity mismatch'):
                e.validate_retained(self.root)

    def test_private_bundle_manifest_detects_corruption(self):
        names = ('observations.json', 'run.json')
        for name in names:
            write_private(self.root/name, {'kind':name})
        archive = self.root/'evidence.tar.gz'
        with tarfile.open(archive, 'w:gz') as tar:
            for name in names:
                raw = (self.root/name).read_bytes()
                item = tarfile.TarInfo(name); item.size = len(raw); item.mode = 0o600
                tar.addfile(item, io.BytesIO(raw))
        archive.chmod(0o600)
        manifest = [dict(path=name, bytes=(self.root/name).stat().st_size,
                         sha256=hashlib.sha256((self.root/name).read_bytes()).hexdigest()) for name in names]
        write_private(self.root/'artifacts.json', manifest)
        receipt = dict(index_sha256=hashlib.sha256((self.root/'artifacts.json').read_bytes()).hexdigest(),
                       archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                       archive_bytes=archive.stat().st_size, upload_status='NOT_RUN')
        write_private(self.root/'artifact-receipt.json', receipt)
        config = dict(resources=dict(max_evidence_bytes=e.MAX_ARCHIVE))
        e.validate_private_bundle(self.root, config)
        manifest[0]['bytes'] += 1
        write_private(self.root/'artifacts.json', manifest)
        with self.assertRaisesRegex(c.Invalid, 'private bundle integrity mismatch'):
            e.validate_private_bundle(self.root, config)

    def test_hosted_summary_requires_safe_runner_metadata(self):
        self.summary['qualification'] = 'hosted-runtime-observation'
        self.summary['github_run_id'] = '123456'
        self.summary['github_attempt'] = 2
        self.summary['runner'] = dict(image_version='ubuntu-24.04 ImageVersion=20261206.1',
                                      kernel='6.8.0-1-generic', docker_version='29.0.1',
                                      logical_cpus=4, available_memory_bytes=4*1024**3,
                                      available_disk_bytes=12*1024**3)
        self.make_archive()
        self.assertEqual(e.verify_archive(self.archive)['qualification'], 'hosted-runtime-observation')
        self.archive.unlink()
        self.summary['runner']['image_version'] = 'ubuntu-24.04 ImageVersion=synthetic-secret/path'
        with self.assertRaisesRegex(c.Invalid, 'hosted runner metadata invalid'):
            self.make_archive()


if __name__ == '__main__':
    unittest.main()
