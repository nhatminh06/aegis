#!/usr/bin/env python3
"""One bounded, interactive M2.3 development cluster; never formal evidence."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import sys
import time

from integration.harness import contracts as c, lifecycle as l, m23
from integration.harness.runtime import private_dir, read_private, write_private, utc


class DevelopmentBackend(m23.ApplicationBackend):
    def prior_cleanup(self):
        development_evidence = self.evidence
        self.evidence = self.evidence.parent.parent / 'm2-3-runtime-evidence' / self.config['run_id']
        try:
            super().prior_cleanup()
        finally:
            self.evidence = development_evidence

    def reserve_creation(self):
        authorization = json.loads(read_private(self.evidence / 'authorization.json'))
        c.require(authorization == {'purpose': 'M2.3 development only',
                                    'run_id': self.config['run_id'],
                                    'max_clusters': 1, 'lifetime_seconds': 2100,
                                    'candidate_commit': self.config['candidate_commit']},
                  'development authorization mismatch')
        ledger = self.root / '.m2-3-development.json'
        c.require(not ledger.exists(), 'development cluster already spent')
        write_private(ledger, {'run_id': self.config['run_id'],
                               'cluster_name': self.config['cluster_name'],
                               'started_at': utc(), 'purpose': 'M2.3 development only'})


def main():
    c.require(os.name == 'posix' and sys.stdin.isatty(), 'interactive native terminal required')
    import subprocess
    c.require(subprocess.check_output(['/usr/bin/docker', 'context', 'show'],
                                      text=True).strip() == 'default',
              'global Docker context changed')
    daemon = subprocess.check_output(['/usr/bin/docker', '--context', 'aegis-m2-local',
                                      'info', '--format', '{{.ID}}'], text=True).strip()
    c.require(bool(daemon), 'approved Docker daemon unavailable')
    common = Path(subprocess.check_output(['git', 'rev-parse', '--path-format=absolute',
                                            '--git-common-dir'], text=True).strip())
    root = Path.home() / '.cache/aegis-integration-runs'
    evidence_root = private_dir(common / 'm2-3-development')
    private_dir(root)
    run_id = secrets.token_hex(16)
    evidence = private_dir(evidence_root / run_id)
    config = l.config_for(root, run_id, hashlib.sha256(daemon.encode()).hexdigest())
    config['timeouts']['job_seconds'] = 2100
    write_private(evidence / 'authorization.json',
                  {'purpose': 'M2.3 development only', 'run_id': run_id,
                   'max_clusters': 1, 'lifetime_seconds': 2100,
                   'candidate_commit': config['candidate_commit']})
    write_private(evidence / 'input.json', config)
    record = evidence / 'private.json'
    backend = DevelopmentBackend(config, root, record)
    lock = c.load_json(c.ROOT / 'locks/dependencies-v1.json')
    deadline = time.monotonic() + 2100
    print('Development run:', run_id, 'evidence:', evidence, flush=True)
    try:
        backend.initialize()
        backend.transition('PREFLIGHT')
        backend.admit(lock)
        backend.transition('ADMITTED')
        backend.acquire(lock)
        backend.transition('PROVISIONING')
        backend.provision(lock)
        backend.transition('CREATED')
        backend.ready_api()
        backend.establish_owner()
        backend.transition('OWNERSHIP_VERIFIED')
        backend.after_owner()
        backend.ready_node()
        backend.startup_deadline = None
        backend.transition('READY')
        backend.transition('TESTING')
        while True:
            backend.admit(lock)
            backend.stable_node()
            try:
                backend.in_testing()
                backend.data['failure'] = None
                backend.save()
                print('DEVELOPMENT_CONNECTIVITY_PASS', flush=True)
                break
            except Exception as exc:
                backend.data['failure'] = 'development_test_failed'
                backend.save()
                print('DEVELOPMENT_TEST_FAILED:', type(exc).__name__, str(exc)[:160], flush=True)
                print('Owned cluster retained for diagnosis. Type retry or cleanup.', flush=True)
                while True:
                    c.require(time.monotonic() < deadline - 180, 'development lifetime exhausted')
                    backend.admit(lock)
                    backend.stable_node()
                    ready, _, _ = select.select([sys.stdin], [], [], 10)
                    if not ready:
                        continue
                    command = sys.stdin.readline().strip()
                    if command == 'retry':
                        break
                    if command == 'cleanup':
                        return 1
                    print('Type retry or cleanup.', flush=True)
        return 0
    finally:
        state = backend.data['state']
        if state == 'TESTING':
            if backend.data['failure']:
                backend.transition('FAILED')
            else:
                backend.transition('CLEANUP')
        elif state in {'PREFLIGHT', 'ADMITTED', 'PROVISIONING', 'CREATED',
                       'OWNERSHIP_VERIFIED', 'READY'}:
            backend.data['failure'] = 'development_incomplete'
            backend.transition('BLOCKED' if state == 'PREFLIGHT' else 'FAILED')
        if backend.data['state'] in {'FAILED', 'BLOCKED'}:
            backend.transition('CLEANUP')
        if backend.data['state'] == 'CLEANUP':
            result = backend.cleanup()
            backend.transition('CLEANED' if result['verified_absent'] else 'CLEANUP_UNVERIFIED')
            print('Development cleanup verified:', result['verified_absent'], flush=True)


if __name__ == '__main__':
    sys.exit(main())
