"""M2.3 dependency and render guards; no cluster or Docker mutation."""
import unittest
from unittest.mock import patch
import time
from pathlib import Path
import hashlib
import io
import tarfile
import tempfile
import json

from integration.harness import contracts as c
from integration.harness import lifecycle as l
from integration.harness import m23
from integration.harness.runtime import write_private


class M23GuardTest(unittest.TestCase):
    def setUp(self):
        self.lock=c.load_json(c.ROOT/'locks/dependencies-v1.json')
        self.entries={e['name']:e for e in self.lock['dependencies']}

    def test_exact_application_dependency_closure(self):
        self.assertEqual(c.admit_dependencies(self.lock,'M2.3')['profile'],'M2.3')
        for name in ('network-probe','composition-inventory'):
            self.assertEqual(self.entries[name]['status'],'RESOLVED')

    def test_cilium_render_rejects_rogue_or_tag_only_images(self):
        images=[m23.IMAGES[n]+':v'+self.entries[n]['version']+'@'+self.entries[n]['digest']
                for n in ('cilium-agent','cilium-operator')]
        render=('kind: DaemonSet\nimage: '+images[0]+'\nkind: Deployment\nimage: '+images[1]+'\n').encode()
        self.assertEqual(m23.exact_rendered_images(render,self.lock),sorted(images))
        for changed in (render.replace(images[0].encode(),b'quay.io/cilium/cilium:v1.20.0'),
                        render+b'image: docker.io/library/alpine:latest\n'):
            with self.assertRaises(c.Invalid):m23.exact_rendered_images(changed,self.lock)

    def test_kind_profile_disables_default_cni_and_kube_proxy(self):
        backend=m23.ApplicationBackend.__new__(m23.ApplicationBackend)
        backend.config={'cluster_name':'aegis-ci-'+'a'*32,'run_id':'a'*32}
        node=self.entries['node']
        value=backend.cluster_configuration(node)
        self.assertTrue(value['networking']['disableDefaultCNI'])
        self.assertEqual(value['networking']['kubeProxyMode'],'none')
        self.assertEqual(value['nodes'][0]['image'],'docker.io/kindest/node@'+node['digest'])

    def test_job_deadline_preserves_cleanup_window(self):
        backend=m23.ApplicationBackend.__new__(m23.ApplicationBackend)
        backend.data={'state':'TESTING'}
        backend.config={'timeouts':{'job_seconds':2100,'cleanup_seconds':180}}
        backend.origin=time.monotonic()-1900
        with patch.object(l.Backend,'invoke',return_value=b'ok') as call:
            self.assertEqual(backend.invoke('probe',['/bin/true'],timeout=300),b'ok')
            self.assertLess(call.call_args.args[2],30)
            backend.origin=time.monotonic()-1921
            with self.assertRaises(c.Invalid):backend.invoke('probe',['/bin/true'])
            backend.data['state']='CLEANUP'
            backend.invoke('cleanup',['/bin/true'],timeout=90)
            self.assertEqual(call.call_args.args[2],90)

    def test_failure_diagnostics_remain_bounded_and_owned(self):
        backend=m23.ApplicationBackend.__new__(m23.ApplicationBackend)
        backend.data={'owner_uid':'expected','identity':{'context':'expected','ca_sha256':'ca'},
                      'provision':{'node_id':'node'},'state':'FAILED'}
        backend.config={'run_id':'a'*32}
        backend.kube_argv=lambda *args: list(args)
        backend.kubeconfig_identity=lambda: {'context':'expected','ca_sha256':'ca'}
        backend.binding=lambda: None
        backend.owned_node=lambda: {'id':'node'}
        backend.executor=type('ExecutorFixture',(),{'records':[]})()
        outputs=[{'metadata':{'uid':'expected','labels':{l.OWNER:'a'*32}}},
                 {'status':{'desiredNumberScheduled':1,'numberReady':0}},
                 {'status':{}},{'status':{}},
                 {'items':[{'metadata':{'name':'cilium-abc'},'status':{
                     'phase':'Pending','containerStatuses':[{'name':'agent','ready':False,
                     'state':{'waiting':{'reason':'ImagePullBackOff'}}}]}}]}]
        values=iter(outputs)
        def invoke(operation,*_args,**_kwargs):
            backend.executor.records.append({'operation':operation,'exit_code':0})
            return __import__('json').dumps(next(values)).encode()
        with patch.object(l.Backend,'diagnostics',return_value={'available':True}),\
             patch.object(backend,'invoke',side_effect=invoke):
            result=backend.diagnostics()
        self.assertEqual(result['m23']['pods'][0]['containers'][0]['reason'],'ImagePullBackOff')
        self.assertEqual(result['m23']['workloads']['daemonset/cilium']['numberReady'],0)

    def test_m23_archive_replays_four_artifacts_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            names=('run.json','observations.json','m23.json','m23-render.yaml')
            files=[]
            with tarfile.open(root/'m23-evidence.tar.gz','w:gz') as archive:
                for name in names:
                    data=(name+'\n').encode()
                    path=root/name;path.write_bytes(data);path.chmod(0o600)
                    files.append(dict(path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
                    item=tarfile.TarInfo(name);item.size=len(data)
                    archive.addfile(item,io.BytesIO(data))
            raw=(root/'m23-evidence.tar.gz').read_bytes()
            write_private(root/'m23-receipt.json',dict(files=files,archive_bytes=len(raw),
                          archive_sha256=hashlib.sha256(raw).hexdigest(),upload_status='NOT_RUN'))
            m23.validate_archive(root,20*1024**2)
            (root/'m23-render.yaml').write_bytes(b'tampered\n')
            with self.assertRaises(c.Invalid):m23.validate_archive(root,20*1024**2)

    def test_single_platform_archive_closure_rejects_missing_blob(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'image.tar'
            config=b'{}';layer=b'layer'
            descriptors=[]
            for blob in (config,layer):
                descriptors.append({'digest':'sha256:'+hashlib.sha256(blob).hexdigest()})
            manifest=json.dumps({'config':descriptors[0],'layers':[descriptors[1]]}).encode()
            manifest_digest='sha256:'+hashlib.sha256(manifest).hexdigest()
            index=json.dumps({'manifests':[{'digest':manifest_digest,
                'mediaType':'application/vnd.oci.image.manifest.v1+json',
                'platform':{'os':'linux','architecture':'amd64'}}]}).encode()
            with tarfile.open(path,'w') as archive:
                for name,data in [('index.json',index),
                    ('blobs/sha256/'+manifest_digest.split(':')[1],manifest),
                    ('blobs/sha256/'+descriptors[0]['digest'].split(':')[1],config),
                    ('blobs/sha256/'+descriptors[1]['digest'].split(':')[1],layer)]:
                    item=tarfile.TarInfo(name);item.size=len(data)
                    archive.addfile(item,io.BytesIO(data))
            self.assertEqual(m23.validate_image_archive(path,descriptors[0]['digest']),manifest_digest)
            with tarfile.open(path,'w') as archive:
                for name,data in [('index.json',index),
                    ('blobs/sha256/'+manifest_digest.split(':')[1],manifest),
                    ('blobs/sha256/'+descriptors[0]['digest'].split(':')[1],config)]:
                    item=tarfile.TarInfo(name);item.size=len(data)
                    archive.addfile(item,io.BytesIO(data))
            with self.assertRaises(c.Invalid):m23.validate_image_archive(path,descriptors[0]['digest'])

    def test_campaign_ledger_has_separate_three_attempt_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for n in range(3):l.reserve_creation(root,str(n)*32,m23.CAMPAIGN_LEDGER)
            with self.assertRaises(c.Invalid):l.reserve_creation(root,'3'*32,m23.CAMPAIGN_LEDGER)
            self.assertFalse((root/'.m2-3-creations.json').exists())

    def test_campaign_authorization_binds_original_ledger(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);root=base/'scratch';root.mkdir(mode=0o700)
            evidence=base/'metadata'/'m2-3-runtime-evidence'/('a'*32)
            evidence.mkdir(parents=True)
            write_private(root/'.m2-3-creations.json',dict(schema_version='aegis.lifecycle.attempts/v1',
                                                          run_ids=['0'*32]*3))
            auth=base/'metadata/m2-3-static/campaign-20261203.json'
            write_private(auth,dict(campaign='M2.3-20261203',authorized_attempts=3,
                                    ledger=m23.CAMPAIGN_LEDGER,original_ledger_sha256='0'*64))
            backend=m23.ApplicationBackend.__new__(m23.ApplicationBackend)
            backend.root=root;backend.evidence=evidence;backend.config={'run_id':'a'*32}
            with self.assertRaises(c.Invalid):backend.reserve_creation()
            self.assertFalse((root/m23.CAMPAIGN_LEDGER).exists())


if __name__=='__main__':unittest.main()
