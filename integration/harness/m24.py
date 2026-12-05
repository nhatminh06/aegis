"""Bounded Flux GitOps scenarios using the qualified Cilium/application lifecycle."""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import time

from integration.harness import contracts as c, lifecycle as l, m23
from integration.harness.runtime import private_dir, read_private, utc, write_private

CONTROLLERS = {'flux-source': 'source-controller', 'flux-kustomize': 'kustomize-controller'}


def ready(obj):
    status = obj.get('status', {})
    return (status.get('observedGeneration') == obj['metadata']['generation'] and
            any(x['type'] == 'Ready' and x['status'] == 'True' and
                x.get('observedGeneration') == obj['metadata']['generation']
                for x in status.get('conditions', [])))


def exact_revision(obj, sha, applied=False):
    status = obj.get('status', {})
    revision = status.get('lastAppliedRevision') if applied else (status.get('artifact') or {}).get('revision')
    return ready(obj) and revision == 'main@sha1:' + sha


def source_files(port):
    c.require(port in {80, 8081}, 'unapproved fixture port')
    result = {}
    for name in ('deployment.yaml', 'service.yaml'):
        raw = (c.ROOT.parent/'apps/aegis-api'/name).read_text()
        raw = '\n'.join(x for x in raw.splitlines() if x.strip() and not x.lstrip().startswith('#'))+'\n'
        if name == 'deployment.yaml':
            c.require(raw.count('          image: ') == 1, 'application image inventory changed')
            raw = raw.replace('          image: ', '          imagePullPolicy: IfNotPresent\n          image: ')
        else:
            c.require(raw.count('      port: 80') == 1, 'Service fixture changed')
            raw = raw.replace('      port: 80', '      port: '+str(port))
        result[name] = raw.encode()
    result['kustomization.yaml'] = b'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n- deployment.yaml\n- service.yaml\ncommonAnnotations:\n  aegis.integration/desired: stable\n'
    return result


def revision_projection(obj, applied=False):
    status = obj['status']
    return dict(generation=obj['metadata']['generation'], observed_generation=status.get('observedGeneration'),
                conditions=[{k: x.get(k) for k in ('type', 'status', 'observedGeneration')}
                            for x in status.get('conditions', [])],
                revision=status['lastAppliedRevision'] if applied else status['artifact']['revision'])


def formal_gate(common, root):
    qualified = json.loads(read_private(Path(common)/'m2-4-static/qualified.json'))
    c.require(qualified['candidate'] == l.candidate_fingerprint() and
              qualified['static_pass'] is True and qualified['independent_review_pass'] is True,
              'frozen candidate static/review qualification missing')
    ledger = json.loads(read_private(Path(root)/'.m2-4-development-additional-20261203.json'))
    evidence = Path(ledger['evidence'])
    config = json.loads(read_private(evidence/'input.json'))
    journal = json.loads(read_private(evidence/'private.json'))
    c.require(journal['state'] == 'CLEANED' and journal['cleanup']['verified_absent'],
              'development cleanup not verified')
    validate_result(evidence/'private.json', config, 'development')


class FluxBackend(m23.ApplicationBackend):
    def __init__(self, *args, phase, **kwargs):
        super().__init__(*args, **kwargs)
        c.require(phase in {'development', 'formal'}, 'unknown M2.4 phase')
        self.phase = phase
        self.port = 80
        self.development_attempts = []
        self.flux = dict(profile='M2.4', phase=phase, run_id=self.config['run_id'],
                         source_mode='isolated read-only smart HTTP', stages=[], controllers={}, sources={})

    def reserve_creation(self):
        if self.phase == 'formal':
            formal_gate(self.evidence.parent.parent, self.root)
        authorization = json.loads(read_private(self.evidence / 'authorization.json'))
        c.require(authorization == dict(profile='M2.4', phase=self.phase,
                  run_id=self.config['run_id'], max_clusters=1, lifetime_seconds=2100),
                  'M2.4 authorization mismatch')
        ledger = self.root / ('.m2-4-development-additional-20261203.json' if self.phase == 'development'
                              else '.m2-4-formal.json')
        c.require(not ledger.exists(), 'M2.4 phase creation allowance exhausted')
        write_private(ledger, dict(run_id=self.config['run_id'], evidence=str(self.evidence),
                                  started_at=utc(), purpose='M2.4 '+self.phase))

    def prior_cleanup(self):
        # Preserve and verify historical ledgers through their original evidence roots.
        current = self.evidence
        self.evidence = current.parent.parent / 'm2-3-runtime-evidence' / self.config['run_id']
        try:
            super().prior_cleanup()
        finally:
            self.evidence = current
        for name in ('.m2-4-development.json', '.m2-4-development-additional-20261203.json', '.m2-4-formal.json'):
            ledger = self.root/name
            if not ledger.exists():
                continue
            value = json.loads(read_private(ledger))
            if value['run_id'] == self.config['run_id']:
                continue
            previous = json.loads(read_private(Path(value['evidence'])/'private.json'))
            c.require(previous['root'] == str(self.root) and
                      previous['config']['docker_daemon_id_sha256'] == self.config['docker_daemon_id_sha256'] and
                      previous['state'] == 'CLEANED' and previous['cleanup']['verified_absent'],
                      'prior M2.4 cleanup not verified')

    def admit(self, lock):
        result = super().admit(lock)
        c.admit_dependencies(lock, 'M2.4')
        return result

    def acquire(self, lock):
        super().acquire(lock)
        entries = {x['name']: x for x in lock['dependencies']}
        for name, controller in CONTROLLERS.items():
            entry = entries[name]
            image = 'ghcr.io/fluxcd/'+controller+'@'+entry['digest']
            manifest = json.loads(self.invoke('m24-registry-preflight',
                [self.tools['docker'], '--context', 'aegis-m2-local', 'manifest', 'inspect', image], timeout=60))
            children = [x for x in manifest['manifests'] if
                        x.get('platform', {}).get('os') == 'linux' and
                        x.get('platform', {}).get('architecture') == 'amd64']
            c.require(len(children) == 1 and children[0]['digest'] == entry['platform_digest'],
                      'Flux platform digest mismatch')

    def install_flux(self):
        lock = c.load_json(c.ROOT/'locks/dependencies-v1.json')
        entries = {x['name']: x for x in lock['dependencies']}
        node = self.data['provision']['node_id']
        for name, controller in CONTROLLERS.items():
            self.admit(lock)
            c.require(self.owned_node() is not None, 'owned node absent before Flux pull')
            entry = entries[name]
            ref = 'ghcr.io/fluxcd/'+controller+':v'+entry['version']+'@'+entry['digest']
            base = ('exec', node, 'crictl', '--runtime-endpoint', 'unix:///run/containerd/containerd.sock',
                    '--image-endpoint', 'unix:///run/containerd/containerd.sock')
            self.docker('m23-cri-pull', *base, 'pull', ref, timeout=180)
            image = json.loads(self.docker('m23-cri-inspect', *base, 'inspecti', '-o', 'json', ref))['status']
            child = c.load_json(c.ROOT/'locks/receipts/m21a'/
                                (name+'-'+entry['platform_digest'].split(':')[1]+'.json'))
            c.require(image['id'] == child['config']['digest'] and
                      any(x.endswith('@'+entry['digest']) or x.endswith('@'+entry['platform_digest'])
                          for x in image['repoDigests']), 'Flux CRI image mismatch')
            self.flux['controllers'][controller] = dict(reference=ref, config_digest=image['id'])
        for path in sorted((c.ROOT/'manifests/flux').glob('[0-9]*.json')):
            # Files are frozen candidate inputs, with CRDs larger than bounded stdin.
            self.checked_kube('m24-flux-install', 'apply', '--server-side', '--field-manager=aegis-m24',
                              '-f', str(path), timeout=60)
        for controller in CONTROLLERS.values():
            self.wait_workload('deployment', controller, 'flux-system', 180)
            pods = json.loads(self.checked_kube('m24-controller-image', '-n', 'flux-system', 'get', 'pods',
                                                '-l', 'app='+controller, '-o', 'json'))['items']
            receipt = self.flux['controllers'][controller]
            c.require(len(pods) == 1 and pods[0]['spec']['containers'][0]['image'] == receipt['reference'] and
                      len(pods[0]['status'].get('containerStatuses', [])) == 1 and
                      all(x['ready'] and receipt['config_digest'] in x['imageID'] or
                          x['ready'] and receipt['reference'].split('@')[1] in x['imageID']
                          for x in pods[0]['status']['containerStatuses']), 'Flux running image mismatch')
            receipt['ready'] = True
            receipt['image_id'] = pods[0]['status']['containerStatuses'][0]['imageID']
        self.save_flux()

    def save_flux(self):
        write_private(self.evidence/'flux-observations.json', self.flux)

    def get(self, kind, name, namespace='flux-system'):
        return json.loads(self.checked_kube('m24-observe', '-n', namespace, 'get', kind, name, '-o', 'json'))

    def apply(self, obj):
        self.checked_kube('m24-test-apply', 'apply', '-f', '-', stdin=json.dumps(obj).encode())

    def git(self, *args):
        return self.invoke('m24-test-git', ['/usr/bin/git', '-c', 'protocol.allow=never',
                          '-C', str(self.run/'source'), *args], timeout=30).decode().strip()

    def commit_source(self, port):
        source = self.run/'source'
        for name, raw in source_files(port).items():
            (source/name).write_bytes(raw)
        self.git('add', '--', 'deployment.yaml', 'service.yaml', 'kustomization.yaml')
        self.git('commit', '--allow-empty', '-m', 'Test service port '+str(port))
        sha = self.git('rev-parse', 'HEAD')
        c.require(re.fullmatch('[0-9a-f]{40}', sha), 'invalid isolated source revision')
        self.git('push', str(self.run/'repo.git'), 'HEAD:refs/heads/main')
        commit = self.invoke('m24-git-commit-receipt', ['/usr/bin/git', '-C', str(source), 'cat-file', 'commit', sha])
        self.flux['sources'][sha] = dict(commit=base64.b64encode(commit).decode(), tree=self.git('rev-parse', 'HEAD^{tree}'),
            files={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in source.iterdir()
                   if p.name in {'deployment.yaml', 'service.yaml', 'kustomization.yaml'}},
            candidate_inputs={name: hashlib.sha256((c.ROOT.parent/'apps/aegis-api'/name).read_bytes()).hexdigest()
                              for name in ('deployment.yaml', 'service.yaml')}, port=port)
        self.save_flux()
        return sha

    def wait_revision(self, sha, started, stage):
        deadline = time.monotonic()+180
        while True:
            source = self.get('gitrepository', 'aegis-test')
            applied = self.get('kustomization', 'aegis-test')
            if exact_revision(source, sha) and exact_revision(applied, sha, True):
                result = dict(stage=stage, expected_commit=sha, source_revision=source['status']['artifact']['revision'],
                              applied_revision=applied['status']['lastAppliedRevision'],
                              latency_ms=int((time.monotonic()-started)*1000), manual_reconcile=False,
                              source_generation=source['metadata']['generation'],
                              applied_generation=applied['metadata']['generation'],
                              source_observation=revision_projection(source),
                              applied_observation=revision_projection(applied, True))
                self.flux['stages'].append(result)
                self.save_flux()
                return
            c.require(time.monotonic() < deadline, 'Flux exact revision readiness deadline')
            time.sleep(2)

    def apply_file(self, name):
        # The inherited connectivity checks must never imperatively deploy the API.
        c.require(name in {'namespace.yaml', 'deployment.yaml', 'service.yaml'}, 'unexpected application file')
        c.require(self.flux['stages'], 'Git deployment has not reconciled')

    def client(self, name, script, image):
        if name.endswith('-a'):
            script = 'nslookup aegis-api.aegis-api.svc.cluster.local >/dev/null; '+script
        script = script.replace('aegis-api.aegis-api.svc.cluster.local',
                                'aegis-api.aegis-api.svc.cluster.local:'+str(self.port))
        script = script.replace('nslookup aegis-api.aegis-api.svc.cluster.local:'+str(self.port),
                                'nslookup aegis-api.aegis-api.svc.cluster.local')
        # Reuse the same owned probe names sequentially in this cluster.
        self.checked_kube('m24-probe-delete', '-n', 'm2-owner-'+self.config['run_id'], 'delete', 'pod', name,
                          '--ignore-not-found', '--grace-period=1', '--wait=true', '--timeout=30s', timeout=40)
        return super().client(name, script, image)

    def connectivity(self, port):
        self.port = port
        service = self.get('service', 'aegis-api', 'aegis-api')
        self.flux['stages'][-1]['observed_service_port'] = service['spec']['ports'][0]['port']
        c.require(service['spec']['ports'][0]['port'] == port, 'Git-driven Service behavior differs')
        super().in_testing()
        self.flux['stages'][-1]['responses'] = json.loads(json.dumps(self.data['application']['responses']))
        self.flux['stages'][-1]['application_image'] = dict(spec_image=self.data['application']['spec_image'],
            image_id=self.data['application']['image_id'])
        self.flux['stages'][-1]['connectivity'] = dict(dns=True, service_http=True, pod_http=True,
                                                    readiness=True, deterministic_work=True, service_port=port)
        self.save_flux()

    def publish_source(self):
        repository = self.run/'repo.git'
        files = {}
        items = []
        for path in sorted(repository.rglob('*')):
            if path.is_file() and not path.is_symlink():
                relative = path.relative_to(repository).as_posix()
                if relative in {'HEAD', 'config'} or relative.startswith(('objects/', 'refs/heads/')):
                    key = 'f'+str(len(files))
                    files[key] = base64.b64encode(path.read_bytes()).decode()
                    items.append(dict(key=key, path=relative))
        c.require(files and sum(map(len, files.values())) < 128*1024, 'Git fixture content bound')
        obj = dict(apiVersion='v1', kind='ConfigMap', metadata=dict(name='git-fixture', namespace='flux-system',
                   labels={l.OWNER: self.config['run_id']}), binaryData=files)
        target = self.run/'git-fixture.json'
        write_private(target, obj)
        self.checked_kube('m24-source-publish', 'apply', '-f', str(target))
        self.repository_items = items

    def install_source(self):
        lock = c.load_json(c.ROOT/'locks/dependencies-v1.json')
        self.admit(lock)
        c.require(self.owned_node() is not None, 'owned node missing before Git fixture pull')
        entry = next(x for x in lock['dependencies'] if x['name'] == 'git-fixture')
        image = 'docker.io/alpine/git:2.49.1@'+entry['digest']
        base = ('exec', self.data['provision']['node_id'], 'crictl', '--runtime-endpoint',
                'unix:///run/containerd/containerd.sock', '--image-endpoint', 'unix:///run/containerd/containerd.sock')
        self.docker('m23-cri-pull', *base, 'pull', image, timeout=180)
        facts = json.loads(self.docker('m23-cri-inspect', *base, 'inspecti', '-o', 'json', image))['status']
        manifest = c.load_json(c.ROOT/'locks/receipts/m24/git-fixture-manifest.json')
        c.require(facts['id'] == manifest['config']['digest'] and
                  any(x.endswith('@'+entry['digest']) for x in facts['repoDigests']), 'Git fixture image mismatch')
        root = c.ROOT/'manifests/git-source'
        self.apply(dict(apiVersion='v1', kind='ConfigMap', metadata=dict(name='git-cgi', namespace='flux-system'),
                        data={'server.pl': (root/'server.pl').read_text()}))
        pod = c.load_json(root/'pod.json')
        pod['spec']['volumes'][0]['configMap']['items'] = self.repository_items
        c.require(pod['spec']['containers'][0]['image'] == image, 'Git fixture manifest differs from lock')
        pod['metadata']['labels'][l.OWNER] = self.config['run_id']
        self.checked_kube('m24-source-restart', '-n', 'flux-system', 'delete', 'pod', 'git-fixture',
                          '--ignore-not-found', '--grace-period=1', '--wait=true', '--timeout=30s', timeout=40)
        self.apply(pod)
        self.apply(c.load_json(root/'service.json'))
        deadline = time.monotonic()+120
        while True:
            observed = self.get('pod', 'git-fixture')
            statuses = observed.get('status', {}).get('containerStatuses', [])
            if len(statuses) == 1 and statuses[0].get('ready'):
                c.require(any(d in statuses[0]['imageID'] for d in (entry['digest'], facts['id'])),
                          'running Git fixture image mismatch')
                break
            c.require(time.monotonic() < deadline, 'Git fixture readiness deadline')
            time.sleep(2)
        self.flux['git_fixture'] = dict(spec_image=image, image_id=statuses[0]['imageID'], ready=True,
                                       config_digest=facts['id'])
        self.save_flux()

    def probe_source(self, sha):
        pod = c.load_json(c.ROOT/'manifests/git-source/pod.json')
        pod['metadata'] = dict(name='git-transport-probe', namespace='flux-system',
                               labels={l.OWNER: self.config['run_id']})
        pod['spec']['restartPolicy'] = 'Never'
        pod['spec']['volumes'] = []
        container = pod['spec']['containers'][0]
        container.pop('readinessProbe')
        container['volumeMounts'] = []
        url = 'http://git-fixture.flux-system.svc.cluster.local:8080/repo.git'
        container['command'] = ['sh', '-ec',
            'nslookup git-fixture.flux-system.svc.cluster.local; '+
            'test "$(git ls-remote '+url+' refs/heads/main | cut -f1)" = '+sha+'; echo M24_TRANSPORT_PASS']
        self.checked_kube('m24-transport-probe-delete', '-n', 'flux-system', 'delete', 'pod', 'git-transport-probe',
                          '--ignore-not-found', '--grace-period=1', '--wait=true', '--timeout=30s', timeout=40)
        self.apply(pod)
        deadline = time.monotonic()+60
        while True:
            observed = self.get('pod', 'git-transport-probe')
            phase = observed.get('status', {}).get('phase')
            if phase in {'Succeeded', 'Failed'}:
                raw = self.checked_kube('m24-transport-probe-log', '-n', 'flux-system', 'logs', 'git-transport-probe')
                c.require(phase == 'Succeeded' and raw.strip().endswith(b'M24_TRANSPORT_PASS'),
                          'in-cluster DNS/HTTP/Git revision probe failed')
                break
            c.require(time.monotonic() < deadline, 'in-cluster Git transport probe deadline')
            time.sleep(2)
        self.flux['transport'] = dict(url=url, dns=True, routing=True, anonymous=True,
                                     tls='not used: isolated cluster HTTP, no credentials', exact_commit=sha,
                                     probe_phase='Succeeded')
        self.save_flux()

    def scenario(self):
        self.install_flux()
        private_dir(self.run/'source')
        self.git('init', '--initial-branch=main')
        # Preserve the operator's configured identity; never change Git configuration.
        identity = subprocess.check_output(['/usr/bin/git', 'var', 'GIT_AUTHOR_IDENT'], text=True).strip()
        match = re.fullmatch(r'(.+) <([^<>]+)> \d+ [+-]\d{4}', identity)
        c.require(match is not None, 'configured Git identity required')
        self.env.update(GIT_AUTHOR_NAME=match[1], GIT_AUTHOR_EMAIL=match[2],
                        GIT_COMMITTER_NAME=match[1], GIT_COMMITTER_EMAIL=match[2])
        self.invoke('m24-test-git-init', ['/usr/bin/git', 'init', '--bare', '--initial-branch=main', str(self.run/'repo.git')])
        self.invoke('m24-test-git-readonly', ['/usr/bin/git', '--git-dir='+str(self.run/'repo.git'),
                                            'config', 'http.receivepack', 'false'])
        # Local filesystem push is the only writer. Flux receives upload-pack access only.
        self.env['GIT_ALLOW_PROTOCOL'] = 'file'
        initial = self.commit_source(80)
        updated = self.commit_source(8081)
        rollback = self.commit_source(80)
        self.git('push', str(self.run/'repo.git'), initial+':refs/heads/main', '--force')
        self.publish_source()
        self.install_source()
        self.probe_source(initial)
        url = 'http://git-fixture.flux-system.svc.cluster.local:8080/repo.git'
        self.apply(dict(apiVersion='source.toolkit.fluxcd.io/v1', kind='GitRepository',
                   metadata=dict(name='aegis-test', namespace='flux-system'),
                   spec=dict(interval='10s', timeout='30s', url=url, ref=dict(branch='main'))))
        self.apply(dict(apiVersion='kustomize.toolkit.fluxcd.io/v1', kind='Kustomization',
                   metadata=dict(name='aegis-test', namespace='flux-system'),
                   spec=dict(interval='10s', retryInterval='10s', timeout='60s', path='./', prune=True,
                             serviceAccountName='aegis-reconciler', targetNamespace='aegis-api',
                             sourceRef=dict(kind='GitRepository', name='aegis-test'))))
        self.wait_revision(initial, time.monotonic(), 'deployment')
        self.connectivity(80)
        started = time.monotonic()
        self.git('push', str(self.run/'repo.git'), updated+':refs/heads/main', '--force')
        self.publish_source()
        self.wait_revision(updated, started, 'update')
        self.connectivity(8081)
        desired = self.get('deployment', 'aegis-api', 'aegis-api')
        c.require(desired['metadata']['annotations']['aegis.integration/desired'] == 'stable', 'desired annotation absent')
        started = time.monotonic()
        raw = self.checked_kube('m24-drift-mutate', '-n', 'aegis-api', 'annotate', 'deployment', 'aegis-api',
                               'aegis.integration/desired=diverged', '--overwrite', '-o', 'json')
        diverged = json.loads(raw)
        c.require(diverged['metadata']['annotations']['aegis.integration/desired'] == 'diverged', 'divergence not observed')
        while True:
            restored = self.get('deployment', 'aegis-api', 'aegis-api')
            if restored['metadata']['annotations'].get('aegis.integration/desired') == 'stable':
                break
            c.require(time.monotonic()-started < 90, 'automatic drift correction deadline')
            time.sleep(1)
        self.flux['drift'] = dict(divergence_observed=True, restored=True, manual_reconcile=False,
                                 divergent_resource_version=diverged['metadata']['resourceVersion'],
                                 restored_resource_version=restored['metadata']['resourceVersion'],
                                 latency_ms=int((time.monotonic()-started)*1000),
                                 divergent_annotation=diverged['metadata']['annotations']['aegis.integration/desired'],
                                 restored_annotation=restored['metadata']['annotations']['aegis.integration/desired'])
        self.save_flux()
        started = time.monotonic()
        self.git('push', str(self.run/'repo.git'), rollback+':refs/heads/main', '--force')
        self.publish_source()
        self.wait_revision(rollback, started, 'rollback')
        self.connectivity(80)
        self.flux['rollback_recovery_ms'] = int((time.monotonic()-started)*1000)
        c.require(self.git('rev-parse', initial+'^{tree}') == self.git('rev-parse', rollback+'^{tree}'),
                  'rollback did not restore known-good desired tree')
        self.flux['rollback_tree_restored'] = True
        self.save_flux()
        self.flux['scenario_complete'] = True
        self.save_flux()

    def in_testing(self):
        if self.phase == 'formal':
            return self.scenario()
        development_lock = c.load_json(c.ROOT/'locks/dependencies-v1.json')
        # Ordinary test defects remain debuggable within this single owned cluster.
        while True:
            attempt_start = len(self.executor.records)
            attempt_candidate = l.candidate_fingerprint()
            try:
                return self.scenario()
            except Exception as exc:
                print('DEVELOPMENT FAILED:', type(exc).__name__, str(exc)[:160],
                      'operation:', next((x['operation'] for x in reversed(self.executor.records)
                                          if x['exit_code'] not in (0, None)), 'assertion'), flush=True)
                print('Owned cluster retained. Repair in another terminal, then enter retry or cleanup.', flush=True)
                # Keep the same owned cluster and deadline while the operator repairs code.
                import select
                while time.monotonic()-self.origin < 1500-180:
                    self.admit(development_lock)
                    if select.select([__import__('sys').stdin], [], [], 5)[0]:
                        command = __import__('sys').stdin.readline().strip()
                        if command == 'cleanup':
                            raise
                        if command == 'retry':
                            import importlib
                            module = importlib.reload(importlib.import_module('integration.harness.m24'))
                            if c.fingerprint(c.load_json(c.ROOT/'locks/dependencies-v1.json')) != self.config['lock_sha256']:
                                print('Dependency changes require a separately authorized development run; cluster retained.', flush=True)
                                continue
                            self.development_attempts.append(dict(candidate=attempt_candidate,
                                commands=self.executor.records[attempt_start:], observations=self.flux,
                                outcome='FAIL', purpose='development only'))
                            write_private(self.evidence/'development-attempts.json', self.development_attempts)
                            del self.executor.records[attempt_start:]
                            for name in ('source', 'repo.git'):
                                path = self.run/name
                                c.require(not path.is_symlink(), 'unsafe test source path')
                                if path.exists():
                                    c.require(path.is_dir(), 'unsafe test source path')
                                    import shutil
                                    shutil.rmtree(path)
                            self.__class__ = module.FluxBackend
                            self.flux = dict(profile='M2.4', phase=self.phase, run_id=self.config['run_id'],
                                             source_mode='isolated read-only smart HTTP', stages=[], controllers={}, sources={})
                            break
                else:
                    raise
                continue


class FluxLifecycle(l.Lifecycle):
    def finish(self):
        if self.b.phase == 'development':
            self.b.flux['development_start_candidate'] = self.candidate
            self.candidate = l.candidate_fingerprint()
        base = super().finish()
        result = dict(self.b.flux, candidate=base['execution']['candidate'],
                      base_run_sha256=hashlib.sha256(read_private(self.b.evidence/'run.json')).hexdigest(),
                      cleanup_verified=base['cleanup']['verified_absent'],
                      outcome='PASS' if base['outcome'] == 'PASS' and self.b.flux.get('scenario_complete') else 'FAIL')
        self.b.save_flux()
        write_private(self.b.evidence/'m24.json', result)
        write_private(self.b.evidence/'development-attempts.json', self.b.development_attempts)
        names = ['run.json', 'observations.json', 'flux-observations.json', 'm24.json', 'development-attempts.json']
        receipt = []
        archive_path = self.b.evidence/'m24-evidence.tar.gz'
        with tarfile.open(archive_path, 'w:gz') as archive:
            for name in names:
                raw = read_private(self.b.evidence/name)
                receipt.append(dict(path=name, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw)))
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(raw))
        archive_path.chmod(0o600)
        c.require(archive_path.stat().st_size <= self.b.config['resources']['max_evidence_bytes'], 'M2.4 evidence size limit')
        write_private(self.b.evidence/'m24-receipt.json', dict(files=receipt,
            archive_sha256=hashlib.sha256(archive_path.read_bytes()).hexdigest()))
        return result


def validate_scenarios(result, commands):
    c.require([x['stage'] for x in result['stages']] == ['deployment', 'update', 'rollback'], 'Flux stages incomplete')
    shas = [x['expected_commit'] for x in result['stages']]
    c.require(len(set(shas)) == 3 and set(result['sources']) == set(shas), 'Git revisions must be distinct')
    transport = result['transport']
    c.require(transport['exact_commit'] == shas[0] and transport['probe_phase'] == 'Succeeded' and
              all(transport[k] is True for k in ('dns', 'routing', 'anonymous')) and
              transport['url'] == 'http://git-fixture.flux-system.svc.cluster.local:8080/repo.git',
              'in-cluster source transport evidence invalid')
    entries = {x['name']: x for x in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']}
    api = entries['aegis-api']
    api_child = c.load_json(c.ROOT/'locks/receipts/m21a'/('aegis-api-'+api['platform_digest'].split(':')[1]+'.json'))
    for index, (stage, port) in enumerate(zip(result['stages'], (80, 8081, 80))):
        sha = stage['expected_commit']
        revision = 'main@sha1:'+sha
        c.require(re.fullmatch('[0-9a-f]{40}', sha) and
                  stage['source_revision'] == stage['applied_revision'] == revision and
                  0 <= stage['latency_ms'] <= 180000 and stage['manual_reconcile'] is False and
                  stage['observed_service_port'] == stage['connectivity']['service_port'] == port and
                  all(stage['connectivity'][k] is True for k in
                      ('dns', 'service_http', 'pod_http', 'readiness', 'deterministic_work')),
                  'Flux revision/connectivity evidence invalid')
        for key in ('source_observation', 'applied_observation'):
            observation = stage[key]
            obj = dict(metadata=dict(generation=observation['generation']),
                       status=dict(observedGeneration=observation['observed_generation'],
                                   conditions=observation['conditions']))
            c.require(ready(obj) and observation['revision'] == revision, 'Flux readiness observation invalid')
        source = result['sources'][sha]
        files = source_files(port)
        c.require(source['port'] == port and source['files'] == {k: hashlib.sha256(v).hexdigest() for k,v in files.items()} and
                  source['candidate_inputs'] == {name: hashlib.sha256((c.ROOT.parent/'apps/aegis-api'/name).read_bytes()).hexdigest()
                                                for name in ('deployment.yaml', 'service.yaml')},
                  'tested source differs from candidate inputs')
        tree = b''
        for name, raw in sorted(files.items()):
            blob = hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).digest()
            tree += b'100644 '+name.encode()+b'\0'+blob
        tree_sha = hashlib.sha1(b'tree '+str(len(tree)).encode()+b'\0'+tree).hexdigest()
        commit = base64.b64decode(source['commit'], validate=True)
        c.require(source['tree'] == tree_sha and commit.startswith(b'tree '+tree_sha.encode()+b'\n') and
                  hashlib.sha1(b'commit '+str(len(commit)).encode()+b'\0'+commit).hexdigest() == sha,
                  'tested Git commit/tree binding invalid')
        if index:
            c.require(b'\nparent '+shas[index-1].encode()+b'\n' in commit, 'Git update ancestry invalid')
        responses = stage['responses']
        c.require(responses['ready'] == {'status':'ready'} and responses['health'] == {'status':'ok'} and
                  responses['work'] == {'input':10, 'result':55} and responses['info']['name'] == 'aegis-api' and
                  responses['info']['version'] in {'v0.1.5', '0.1.5'} and
                  re.fullmatch('[0-9a-f]{40}', responses['info']['commit']), 'application response evidence invalid')
        image = stage['application_image']
        c.require(image['spec_image'].endswith('@'+api['digest']) and
                  any(d in image['image_id'] for d in (api['digest'],api['platform_digest'],api_child['config']['digest'])),
                  'application runtime image evidence invalid')
    c.require(result['sources'][shas[0]]['tree'] == result['sources'][shas[2]]['tree'] and
              type(result['rollback_recovery_ms']) is int and 0 <= result['rollback_recovery_ms'] <= 480000,
              'rollback desired state or recovery measurement invalid')
    drift = result['drift']
    c.require(drift['divergence_observed'] is True and drift['restored'] is True and drift['manual_reconcile'] is False and
              drift['divergent_annotation'] == 'diverged' and drift['restored_annotation'] == 'stable' and
              0 <= drift['latency_ms'] <= 90000 and
              drift['divergent_resource_version'] != drift['restored_resource_version'], 'drift evidence invalid')
    c.require(set(result['controllers']) == set(CONTROLLERS.values()), 'controller inventory invalid')
    for dependency, controller in CONTROLLERS.items():
        observed = result['controllers'][controller]
        entry = entries[dependency]
        child = c.load_json(c.ROOT/'locks/receipts/m21a'/(dependency+'-'+entry['platform_digest'].split(':')[1]+'.json'))
        c.require(observed['ready'] is True and observed['reference'] == 'ghcr.io/fluxcd/'+controller+':v'+entry['version']+'@'+entry['digest'] and
                  observed['config_digest'] == child['config']['digest'] and
                  any(d in observed['image_id'] for d in (entry['digest'], entry['platform_digest'], child['config']['digest'])),
                  'controller runtime image evidence invalid')
    fixture = result['git_fixture']
    entry = entries['git-fixture']
    manifest = c.load_json(c.ROOT/'locks/receipts/m24/git-fixture-manifest.json')
    c.require(fixture['ready'] is True and fixture['spec_image'] == 'docker.io/alpine/git:2.49.1@'+entry['digest'] and
              fixture['config_digest'] == manifest['config']['digest'] and
              any(d in fixture['image_id'] for d in (entry['digest'], fixture['config_digest'])), 'Git source image evidence invalid')
    good = [x for x in commands if x['exit_code'] == 0 and
            not any(x[k] for k in ('timed_out', 'truncated', 'interrupted'))]
    required = {'m24-flux-install', 'm24-controller-image', 'm24-source-publish', 'm24-drift-mutate',
                'm24-test-git-init', 'm24-git-commit-receipt', 'm24-test-apply', 'm24-observe',
                'm24-transport-probe-log',
                'm23-cri-pull', 'm23-cri-inspect', 'm23-app-pods', 'm23-service-endpoint'}
    c.require(required <= {x['operation'] for x in good} and
              sum(x['operation'] == 'm23-client-create' for x in good) >= 6 and
              sum(x['operation'] == 'm23-client-log' for x in good) >= 6 and
              sum(x['operation'] == 'm24-source-publish' for x in good) >= 3 and
              sum(x['operation'] == 'm24-git-commit-receipt' for x in good) == 3,
              'M2.4 scenario commands missing')
    c.require(not any(x['operation'].startswith('m23-apply-') for x in commands), 'API was imperatively applied')
    c.require(not any('reconcile.fluxcd.io/requestedAt' in str(x.get('argv', [])) or
                      ('flux' in x.get('argv', []) and 'reconcile' in x.get('argv', [])) for x in commands),
              'manual reconciliation invalidates automatic latency claims')
    return True


def validate_result(record, config, phase):
    receipt = json.loads(read_private(record.parent/'m24-receipt.json'))
    archive_path = record.parent/'m24-evidence.tar.gz'
    c.require(archive_path.stat().st_size <= config['resources']['max_evidence_bytes'] and
              hashlib.sha256(archive_path.read_bytes()).hexdigest() == receipt['archive_sha256'], 'M2.4 archive integrity mismatch')
    expected = {'run.json', 'observations.json', 'flux-observations.json', 'm24.json', 'development-attempts.json'}
    c.require(len(receipt['files']) == 5 and {x['path'] for x in receipt['files']} == expected, 'M2.4 artifact inventory invalid')
    with tarfile.open(archive_path, 'r:gz') as archive:
        members = archive.getmembers()
        c.require(len(members) == 5 and {x.name for x in members} == expected and
                  all(x.isfile() and x.size <= (8 if x.name in {'run.json','observations.json'} else 2)*1024**2 for x in members), 'unsafe M2.4 archive')
        for item in receipt['files']:
            raw = read_private(record.parent/item['path'])
            c.require(len(raw) == item['bytes'] and hashlib.sha256(raw).hexdigest() == item['sha256'] and
                      archive.extractfile(item['path']).read() == raw, 'M2.4 artifact changed')
    base = json.loads(read_private(record.parent/'run.json'))
    result = json.loads(read_private(record.parent/'m24.json'))
    attempts = json.loads(read_private(record.parent/'development-attempts.json'))
    c.require(type(attempts) is list and (phase == 'development' or not attempts),
              'formal run contains development retries')
    for attempt in attempts:
        c.require(attempt['outcome'] == 'FAIL' and attempt['purpose'] == 'development only' and
                  type(attempt['commands']) is list and attempt['candidate']['baseline_commit'] == config['candidate_commit'],
                  'development attempt history invalid')
    observations = json.loads(read_private(record.parent/'flux-observations.json'))
    c.require(all(result[k] == v for k,v in observations.items()), 'M2.4 observations/result mismatch')
    c.require(l.validate_execution_evidence(base, record.parent, config), 'lifecycle evidence invalid')
    c.require(result['profile'] == 'M2.4' and result['phase'] == phase and result['run_id'] == config['run_id'] and
              result['candidate'] == base['execution']['candidate'] and result['outcome'] == 'PASS' and
              result['cleanup_verified'] and result['scenario_complete'] and result['rollback_tree_restored'] and
              result['base_run_sha256'] == hashlib.sha256(read_private(record.parent/'run.json')).hexdigest(),
              'Flux qualification identity/outcome invalid')
    validate_scenarios(result, base['execution']['commands'])
    return True


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['run', 'validate', 'cleanup'])
    parser.add_argument('--phase', required=True, choices=['development', 'formal'])
    parser.add_argument('--config', required=True)
    parser.add_argument('--root', required=True)
    parser.add_argument('--record', required=True)
    parser.add_argument('--authorize-runtime', action='store_true')
    args = parser.parse_args()
    config = json.loads(read_private(args.config))
    record = Path(args.record)
    c.validate_config(config, args.root)
    if args.operation == 'validate':
        return 0 if validate_result(record, config, args.phase) else 1
    c.require(args.authorize_runtime, 'runtime authorization required')
    common = Path(subprocess.check_output(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], text=True).strip())
    c.require(record == common/('m2-4-'+args.phase)/config['run_id']/'private.json', 'M2.4 journal path mismatch')
    if args.operation == 'run' and args.phase == 'formal':
        formal_gate(common, Path(args.root))
    with l.exclusive(args.root):
        backend = FluxBackend(config, args.root, record, phase=args.phase)
        if args.operation == 'cleanup':
            return 0 if l.recover(backend)['verified_absent'] else 3
        result = FluxLifecycle(backend, c.load_json(c.ROOT/'locks/dependencies-v1.json')).execute()
        return 0 if result['outcome'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
