"""A denial requires the named policy and cause, rather than a failed command."""
import unittest
from integration.harness.m25 import classify_response, SIGNATURE


class AdmissionResponseTests(unittest.TestCase):
    def test_named_unsigned_denial(self):
        text='admission webhook denied request: verify-aegis-api-image verify-aegis-api-signature: no signatures found'
        self.assertTrue(classify_response(1,text,SIGNATURE,'no signatures found'))
        self.assertFalse(classify_response(0,text,SIGNATURE,'no signatures found'))

    def test_external_failure_is_not_denial(self):
        for cause in ['no such host','failed calling webhook','TLS handshake','manifest unknown',
                      'context deadline','unauthorized: authentication required']:
            text='denied verify-aegis-api-image verify-aegis-api-signature no signatures found '+cause
            self.assertFalse(classify_response(1,text,SIGNATURE,'no signatures found'))

    def test_wrong_policy_or_cause_is_not_denial(self):
        self.assertFalse(classify_response(1,'denied by RBAC',SIGNATURE))
        self.assertFalse(classify_response(1,'denied verify-aegis-api-image verify-aegis-api-signature identity mismatch',SIGNATURE,'no signatures found'))

    def test_wrong_signer_requires_identity_mismatch(self):
        cause='none of the expected identities matched'
        self.assertTrue(classify_response(1,'denied verify-aegis-api-image verify-aegis-api-signature: '+cause,SIGNATURE,cause))
        self.assertFalse(classify_response(1,'denied verify-aegis-api-image verify-aegis-api-signature: no matching signatures',SIGNATURE,cause))


class FixtureResumeTests(unittest.TestCase):
    def test_resume_checks_owner_and_image_without_duplicate_create(self):
        from copy import deepcopy
        from integration.harness.m25 import AdmissionBackend
        from integration.harness import contracts as c, lifecycle as l
        backend=object.__new__(AdmissionBackend)
        backend.config={'run_id':'a'*32};backend.admission={}
        obj={'kind':'Pod','metadata':{'name':'test','namespace':'owned'},
             'spec':{'containers':[{'name':'main','image':'example@sha256:verified'}]}}
        observed=deepcopy(obj);observed['metadata'].update(uid='uid',labels={l.OWNER:'a'*32})
        backend.checked_kube=lambda *args: b'existing'
        backend.get=lambda *args: deepcopy(observed)
        backend.save_admission=lambda: None
        backend.request=lambda *args,**kwargs: self.fail('must resume existing fixture')
        backend.ensure_fixture(deepcopy(obj))
        observed['metadata']['labels'][l.OWNER]='different-owner'
        with self.assertRaises(c.Invalid):backend.ensure_fixture(deepcopy(obj))
        observed['metadata']['labels'][l.OWNER]='a'*32
        observed['spec']['containers'][0]['image']='changed'
        with self.assertRaises(c.Invalid):backend.ensure_fixture(deepcopy(obj))

    def test_persisted_ephemeral_retry_resumes_without_duplicate_update(self):
        from copy import deepcopy
        from integration.harness.m25 import AdmissionBackend
        from integration.harness import contracts as c
        backend=object.__new__(AdmissionBackend)
        backend.namespace='owned';backend.current_case='ADM-09'
        backend.admission={'cases':{'ADM-09':{'observations':[]}}}
        image='example@sha256:verified'
        container=dict(name='debug-pinned',image=image,imagePullPolicy='IfNotPresent',command=['sleep','5'],
            securityContext=dict(privileged=False,allowPrivilegeEscalation=False,runAsNonRoot=True,
                                 runAsUser=65532,capabilities=dict(drop=['ALL'])))
        pod={'spec':{'ephemeralContainers':[container]},
             'status':{'ephemeralContainerStatuses':[{'name':'debug-pinned','state':{'running':{}}}]}}
        backend.get_pod=lambda *args:deepcopy(pod)
        backend.request=lambda *args,**kwargs:self.fail('must not append an existing ephemeral container')
        backend.ephemeral('base',image,persist=True,suffix='pinned')
        self.assertTrue(backend.admission['cases']['ADM-09']['observations'][-1]['ephemeral_started'])
        container['image']='changed'
        with self.assertRaises(c.Invalid):backend.ephemeral('base',image,persist=True,suffix='pinned')


class DevelopmentMemoryTests(unittest.TestCase):
    def test_monitored_contract_keeps_legacy_floor(self):
        from copy import deepcopy
        from integration.harness import contracts as c
        from integration.tests.test_contracts import ContractsTest, NOW
        f=ContractsTest();f.setUp()
        try:
            config=deepcopy(f.cfg);config['resources']['min_memory_bytes']=2*1024**3
            with self.assertRaises(c.Invalid):c.validate_config(config,f.root)
            config['m25_resource_contract']='monitored-memory-v1'
            c.validate_config(config,f.root)
            from integration.harness.lifecycle import Backend
            with self.assertRaisesRegex(c.Invalid,'resource contract forbidden'):
                Backend(config,f.root,f.root/'unused-record.json')
            obs=deepcopy(f.resources);obs['available_memory_bytes']=obs['docker_available_memory_bytes']=3*1024**3
            c.validate_resources(obs,config['resources'],NOW,config)
            obs['available_memory_bytes']=obs['docker_available_memory_bytes']=1024**3
            with self.assertRaises(c.Invalid):c.validate_resources(obs,config['resources'],NOW,config)
        finally:f.doCleanups()

    def test_exception_preserves_formal_floor_and_other_resource_checks(self):
        from copy import deepcopy
        from integration.harness import contracts as c
        from integration.tests.test_contracts import ContractsTest, NOW
        f=ContractsTest();f.setUp()
        try:
            obs=deepcopy(f.resources);obs['available_memory_bytes']=obs['docker_available_memory_bytes']=9*1024**3
            with self.assertRaises(c.Invalid):c.validate_resources(obs,f.cfg['resources'],NOW,f.cfg)
            c.validate_resources(obs,f.cfg['resources'],NOW,f.cfg,startup_floor=False)
            development=deepcopy(f.cfg);development['development_resource_exception']='M2.5-development-memory-20261205'
            c.validate_resources(obs,development['resources'],NOW,development)
            from integration.harness.lifecycle import Backend
            with self.assertRaisesRegex(c.Invalid,'exception forbidden'):
                Backend(development,f.root,f.root/'unused-record.json')
            obs['logical_cpus']=1
            with self.assertRaises(c.Invalid):c.validate_resources(obs,development['resources'],NOW,development)
            obs['logical_cpus']=12;obs['available_disk_bytes']=1
            with self.assertRaises(c.Invalid):c.validate_resources(obs,development['resources'],NOW,development)
        finally:f.doCleanups()


class SamplerReloadTests(unittest.TestCase):
    def test_sampler_follows_reloaded_backend_probe(self):
        from integration.harness.lifecycle import Lifecycle
        class Base:
            config={'resources':{}}
            def probe(self):return 'base'
        class Before(Base):
            def probe(self):return super().probe()
        class After(Base):
            def probe(self):return 'reloaded'
        backend=Before();lifecycle=Lifecycle(backend,{})
        self.assertEqual(lifecycle.sampler.probe(),'base')
        backend.__class__=After
        self.assertEqual(lifecycle.sampler.probe(),'reloaded')


class HealthMonitorTests(unittest.TestCase):
    def test_bounded_queries_check_ephemeral_oom(self):
        import json
        from unittest.mock import patch
        from integration.harness import contracts as c, lifecycle as l, m24
        from integration.harness.m25 import AdmissionBackend
        backend=object.__new__(AdmissionBackend)
        backend.config={'run_id':'a'*32}
        backend.data={'node_uid':'node-uid','owner_uid':'owner-uid','state':'TESTING',
                      'provision':{'node_id':'owned-node'}}
        backend.docker=lambda *args:b'oom 0\noom_kill 0\n'
        backend.kubeconfig_identity=lambda:None
        backend.kube_argv=lambda *args:list(args)
        seen=[]
        def invoke(_,argv,**kwargs):
            seen.append(argv)
            if 'namespace' in argv:return json.dumps({'metadata':{'uid':'owner-uid','labels':{l.OWNER:'a'*32}}}).encode()
            if 'nodes' in argv:return json.dumps({'items':[{'metadata':{'uid':'node-uid'},'status':{'conditions':[
                {'type':x,'status':'False'} for x in ('MemoryPressure','DiskPressure','PIDPressure')]}}]}).encode()
            return b'OOMKilled'
        backend.invoke=invoke
        with patch.object(m24.FluxBackend,'probe',return_value={}):
            backend.docker=lambda *args:b'oom 1\noom_kill 0\n'
            with self.assertRaisesRegex(c.Invalid,'cgroup memory event'):
                backend.probe()
            backend.docker=lambda *args:b'oom 0\noom_kill 0\n'
            with self.assertRaisesRegex(c.Invalid,'Pod OOM'):
                backend.probe()
        self.assertEqual(len(seen),3)
        self.assertIn('ephemeralContainerStatuses',seen[-1][-1])


class FinalizationFailureTests(unittest.TestCase):
    def test_overflow_retains_failed_result_and_cleanup_without_false_pass(self):
        import json,tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from integration.harness import lifecycle as l, contracts as c, m25
        with tempfile.TemporaryDirectory() as directory:
            backend=SimpleNamespace(phase='development',config={'run_id':'a'*32},evidence=Path(directory),
                data={'cleanup':{'verified_absent':True}},
                admission={'cases':{'ADM-01':{'outcome':'NOT_RUN'}}})
            run=object.__new__(m25.AdmissionLifecycle);run.b=backend;run.candidate={}
            with patch.object(l.Lifecycle,'finish',side_effect=c.Invalid('record overflow')),patch.object(l,'candidate_fingerprint',return_value={}):
                result=run.finish()
            self.assertEqual(result['outcome'],'FAIL')
            self.assertTrue(result['cleanup_verified'])
            self.assertEqual(json.loads((Path(directory)/'m25.json').read_text())['finalization_error'],'record overflow')

    def test_formal_requires_real_scenario_command_receipts(self):
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from integration.harness import lifecycle as l, m25
        from integration.tests.test_m24 import FluxTests
        from integration.harness.runtime import write_private
        flux,commands=FluxTests().fixture()
        with tempfile.TemporaryDirectory() as directory:
            evidence=Path(directory);write_private(evidence/'run.json',{})
            admission=dict(checkpoints=['network-ready','kyverno-ready','flux-baseline','regressions'],
                           scenario_complete=True,cases={x:dict(outcome='PASS',observations=[dict(
                               exit_code=0,response='accepted',expected_policy=None,expected_reason=None,passed=True)])
                               for x in m25.CASES})
            backend=SimpleNamespace(phase='formal',config={'run_id':'a'*32},evidence=evidence,
                                    data={'cleanup':{'verified_absent':True}},admission=admission,flux=flux)
            run=object.__new__(m25.AdmissionLifecycle);run.b=backend
            base=dict(outcome='PASS',execution=dict(candidate={},commands=commands),cleanup={'verified_absent':True})
            with patch.object(l.Lifecycle,'finish',return_value=base):
                self.assertTrue(run.finish()['command_receipts_validated'])
                base['execution']['commands']=[]
                failed=run.finish()
            self.assertEqual(failed['outcome'],'FAIL')
            self.assertFalse(failed['command_receipts_validated'])

    def test_formal_namespace_bootstrap_keeps_flux_command_gate(self):
        from integration.harness import contracts as c, m24
        from integration.tests.test_m24 import FluxTests
        result,commands=FluxTests().fixture()
        commands.append(dict(commands[0],operation='m25-namespace'))
        self.assertTrue(m24.validate_scenarios(result,commands))
        commands[-1]['operation']='m23-apply-namespace.yaml'
        with self.assertRaisesRegex(c.Invalid,'imperatively applied'):
            m24.validate_scenarios(result,commands)
