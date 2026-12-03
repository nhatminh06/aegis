"""Synthetic negative controls; these tests never qualify runtime."""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from integration.harness import contracts as c, m24


class FluxTests(unittest.TestCase):
    def fixture(self):
        entries = {x['name']: x for x in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']}
        result = dict(stages=[], sources={}, controllers={}, rollback_recovery_ms=5000,
                      drift=dict(divergence_observed=True, restored=True, manual_reconcile=False,
                                 divergent_annotation='diverged', restored_annotation='stable',
                                 divergent_resource_version='12', restored_resource_version='13', latency_ms=2000))
        parent = None
        for stage,port in zip(('deployment','update','rollback'), (80,8081,80)):
            files = m24.source_files(port)
            tree = b''.join(b'100644 '+n.encode()+b'\0'+hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).digest()
                            for n,raw in sorted(files.items()))
            tree_sha = hashlib.sha1(b'tree '+str(len(tree)).encode()+b'\0'+tree).hexdigest()
            commit = ('tree '+tree_sha+'\n'+('parent '+parent+'\n' if parent else '')+
                      'author Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\n'+stage+'\n').encode()
            sha = hashlib.sha1(b'commit '+str(len(commit)).encode()+b'\0'+commit).hexdigest()
            revision = 'main@sha1:'+sha
            observation = dict(generation=1, observed_generation=1, revision=revision,
                               conditions=[dict(type='Ready',status='True',observedGeneration=1)])
            result['sources'][sha] = dict(port=port,tree=tree_sha,commit=base64.b64encode(commit).decode(),
                files={n:hashlib.sha256(v).hexdigest() for n,v in files.items()},
                candidate_inputs={n:hashlib.sha256((c.ROOT.parent/'apps/aegis-api'/n).read_bytes()).hexdigest()
                                  for n in ('deployment.yaml','service.yaml')})
            result['stages'].append(dict(stage=stage,expected_commit=sha,source_revision=revision,applied_revision=revision,
                source_observation=deepcopy(observation),applied_observation=deepcopy(observation),latency_ms=1000,
                manual_reconcile=False,observed_service_port=port,
                connectivity=dict(dns=True,service_http=True,pod_http=True,readiness=True,deterministic_work=True,service_port=port),
                responses=dict(ready={'status':'ready'},health={'status':'ok'},work={'input':10,'result':55},
                               info=dict(name='aegis-api',version='v0.1.5',commit='a'*40)),
                application_image=dict(spec_image='example@'+entries['aegis-api']['digest'],image_id=entries['aegis-api']['digest'])))
            parent = sha
        for dependency,controller in m24.CONTROLLERS.items():
            e=entries[dependency]
            child=c.load_json(c.ROOT/'locks/receipts/m21a'/(dependency+'-'+e['platform_digest'].split(':')[1]+'.json'))
            result['controllers'][controller]=dict(ready=True,reference='ghcr.io/fluxcd/'+controller+':v'+e['version']+'@'+e['digest'],
                image_id=e['platform_digest'],config_digest=child['config']['digest'])
        e=entries['git-fixture'];manifest=c.load_json(c.ROOT/'locks/receipts/m24/git-fixture-manifest.json')
        result['git_fixture']=dict(ready=True,spec_image='docker.io/alpine/git:2.49.1@'+e['digest'],
                                   image_id=e['digest'],config_digest=manifest['config']['digest'])
        result['transport']=dict(exact_commit=result['stages'][0]['expected_commit'],probe_phase='Succeeded',
            dns=True,routing=True,anonymous=True,url='http://git-fixture.flux-system.svc.cluster.local:8080/repo.git')
        operations=['m24-transport-probe-log','m24-flux-install','m24-controller-image','m24-source-publish','m24-drift-mutate',
                    'm24-test-git-init','m24-git-commit-receipt','m24-test-apply','m24-observe','m23-cri-pull',
                    'm23-cri-inspect','m23-app-pods','m23-service-endpoint']
        operations += ['m23-client-create']*6+['m23-client-log']*6+['m24-source-publish']*2+['m24-git-commit-receipt']*2
        commands=[dict(operation=x,exit_code=0,timed_out=False,truncated=False,interrupted=False,argv=[]) for x in operations]
        return result,commands

    def test_complete_synthetic_scenario(self):
        self.assertTrue(m24.validate_scenarios(*self.fixture()))

    def test_reject_incomplete_or_changed_scenario(self):
        mutations=[lambda r,c:r['stages'][1].update(observed_service_port=80),
                   lambda r,c:r['stages'][1].update(expected_commit=r['stages'][0]['expected_commit']),
                   lambda r,c:r['stages'][0].update(applied_revision='main@sha1:'+'b'*40),
                   lambda r,c:r['stages'][0]['applied_observation'].update(observed_generation=0),
                   lambda r,c:r['stages'][1]['responses']['work'].update(result=56),
                   lambda r,c:r['drift'].update(manual_reconcile=True),
                   lambda r,c:r['drift'].update(divergent_annotation='stable'),
                   lambda r,c:r['controllers']['source-controller'].update(image_id='wrong'),
                   lambda r,c:r.update(rollback_recovery_ms=-1),
                   lambda r,c:r['sources'][r['stages'][0]['expected_commit']].update(commit=base64.b64encode(b'forged').decode()),
                   lambda r,c:c.clear(),
                   lambda r,c:c[0].update(operation='m23-apply-deployment.yaml')]
        for mutation in mutations:
            with self.subTest(mutation=mutations.index(mutation)):
                result,commands=self.fixture();mutation(result,commands)
                with self.assertRaises(c.Invalid):m24.validate_scenarios(result,commands)

    def test_exact_revision_rejects_stale_ready(self):
        obj=dict(metadata=dict(generation=2),status=dict(observedGeneration=1,
                 artifact=dict(revision='main@sha1:'+'a'*40),conditions=[dict(type='Ready',status='True',observedGeneration=1)]))
        self.assertFalse(m24.exact_revision(obj,'a'*40))
        obj['status']['observedGeneration']=2;obj['status']['conditions'][0]['observedGeneration']=2
        self.assertTrue(m24.exact_revision(obj,'a'*40))
        self.assertFalse(m24.exact_revision(obj,'b'*40))

    def test_installation_closure_and_permissions(self):
        root=c.ROOT/'manifests/flux'
        objects=[c.load_json(p) for p in root.glob('[0-9]*.json')]
        self.assertEqual({o['metadata']['name'] for o in objects if o['kind']=='Deployment'},set(m24.CONTROLLERS.values()))
        self.assertFalse(any(o['kind'] in {'ClusterRole','ClusterRoleBinding'} for o in objects))
        for o in objects:
            if o['kind']=='Deployment':
                container=o['spec']['template']['spec']['containers'][0]
                self.assertIn('@sha256:',container['image'])
                self.assertIn('--watch-all-namespaces=false',container['args'])
        provenance=c.load_json(root/'provenance.json')
        self.assertEqual(hashlib.sha256((c.ROOT/'locks/receipts/m24/install.yaml').read_bytes()).hexdigest(),provenance['sha256'])

    def test_git_server_routes_and_revision(self):
        import socket
        import time
        import urllib.request
        import urllib.error
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);repo=root/'repo.git'
            subprocess.run(['git','init','--bare',str(repo)],check=True,capture_output=True)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            projection=root/'projection';projection.mkdir()
            (projection/'..data').symlink_to(repo,target_is_directory=True)
            for name in ('HEAD','config','objects','refs'):
                (projection/name).symlink_to(Path('..data')/name)
            script=(c.ROOT/'manifests/git-source/server.pl').read_text().replace('LocalPort=>8080','LocalPort=>'+str(port)).replace('/repos/repo.git',str(projection))
            path=root/'server.pl';path.write_text(script)
            process=subprocess.Popen(['perl',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                url='http://127.0.0.1:'+str(port)
                for _ in range(50):
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                    except OSError:time.sleep(.02)
                for suffix in ('/../private','/repo.git/git-receive-pack','/repo.git/info/refs?service=git-receive-pack'):
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(url+suffix,timeout=2)
                    self.assertEqual(error.exception.code,403)
                    error.exception.close()
                with urllib.request.urlopen(url+'/repo.git/info/refs?service=git-upload-pack',timeout=2) as response:
                    raw=response.read()
                self.assertTrue(raw.startswith(b'001e# service=git-upload-pack\n0000'))
                subprocess.run(['git','ls-remote',url+'/repo.git'],check=True,capture_output=True,timeout=3)
            finally:
                process.terminate();process.wait(timeout=3)

    def test_formal_gate_rejects_missing_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises((c.Invalid,FileNotFoundError)):
                m24.formal_gate(Path(directory),Path(directory))


if __name__=='__main__':unittest.main()
