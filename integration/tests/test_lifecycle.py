"""Synthetic offline lifecycle tests: no Docker, Kubernetes, downloads or child processes."""
from copy import deepcopy
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from integration.harness import contracts as c
from integration.harness import lifecycle as l
from integration.harness import runtime as r
from integration.tests import test_contracts as fixtures

STAMP = '2026-12-02T12:00:00Z'


class FakeBackend(l.Backend):
    def __init__(self,*args,observation,identity,**kwargs):
        super().__init__(*args,**kwargs)
        self.observation = deepcopy(observation)
        self.identity = deepcopy(identity)
        self.order = []
        self.cleanup_ok = True

    def probe(self):
        self.order.append('probe')
        obs = dict(self.observation,observed_at=STAMP)
        return dict(observation=obs,available_memory_bytes=obs['available_memory_bytes'],scratch_available_bytes=obs['available_disk_bytes'],docker_available_disk_bytes=obs['docker_available_disk_bytes'],scratch_backing_sha256='1'*64,docker_backing_sha256='1'*64,owned_container_memory_bytes=None,cpu_time_ms=12,scratch_capacity_bytes=30*r.GIB,docker_capacity_bytes=30*r.GIB,scratch_allocated_bytes=4096)

    def acquire(self,lock):
        self.order.append('acquire')
        self.data['dependencies'] = [dict(name=e['name'],version=e['version'],digest=e['digest'],verified=True) for e in lock['dependencies'] if e['name'] in c.LIFECYCLE_DEPS]
        self.data['image_id'] = 'sha256:'+'e'*64

    def log_operation(self,op):
        self.executor.records.append(dict(operation=op,argv=['/synthetic/'+op],started_at=STAMP,finished_at=STAMP,duration_ms=0,exit_code=0,timed_out=False,truncated=False,interrupted=False))

    def provision(self,lock):
        self.order.append('create')
        self.log_operation('kind-create')
        self.data['provision'] = dict(run_id=self.config['run_id'])

    def ready_api(self, inject_failure=False):
        self.order.append('api')
        self.log_operation('api-ready')
        if inject_failure:raise l.InjectedReadinessFailure('synthetic API readiness rejection')

    def establish_owner(self):
        self.data['identity'] = self.identity
        self.data['owner_uid'] = 'synthetic-owner'

    def ready_node(self):self.order.append('node')

    def stable_node(self):self.order.append('stable')

    def diagnostics(self):return dict(available=False,reason='synthetic_only')

    def cleanup(self):
        self.order.append('cleanup')
        if self.data['provision'] and self.cleanup_ok:
            self.log_operation('owned-node-remove');self.log_operation('owned-network-remove')
        self.executor.interrupted = False
        self.data['cleanup'] = dict(started_at=STAMP,finished_at=STAMP,attempted=True,verified_absent=self.cleanup_ok,node_absent=self.cleanup_ok,api_listener_closed=self.cleanup_ok,scratch_removed=self.cleanup_ok,daemon_reachable=True,residual_resources=[] if self.cleanup_ok else ['synthetic-residual'],outcome='PASS' if self.cleanup_ok else 'UNVERIFIED')
        return self.data['cleanup']


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        f = fixtures.ContractsTest();f.setUp();self.addCleanup(f.doCleanups)
        self.f = f
        self.cfg = deepcopy(f.cfg)
        self.cfg['docker_context']='aegis-m2-local'
        self.cfg['harness_revision']=self.cfg['candidate_commit']
        self.cfg['test_selection']=list(c.LIFECYCLE_TESTS)
        self.cfg['run_id']='2'*32
        self.cfg['cluster_name']='aegis-ci-'+'2'*32
        self.cfg['context']='kind-'+self.cfg['cluster_name']
        run=f.root/self.cfg['run_id']
        for key,leaf in [('run_dir',''),('kubeconfig','kubeconfig'),('artifacts','artifacts'),('kind_config','kind.yaml')]:self.cfg[key]=str(run/leaf)
        self.cfg['ownership_marker']='aegis.integration/v1:'+self.cfg['run_id']
        self.obs=dict(f.resources,docker_context='aegis-m2-local')
        self.identity=dict(f.identity,docker_context='aegis-m2-local',context=self.cfg['context'])
        self.evidence=f.root/'evidence';self.evidence.mkdir(mode=0o700)
        self.b=FakeBackend(self.cfg,f.root,self.evidence/'private.json',observation=self.obs,identity=self.identity)
        self.clock=Mock(return_value=0.0)
        self.addCleanup(patch.stopall)
        patch.object(l,'utc',return_value=STAMP).start()
        patch.object(r,'utc',return_value=STAMP).start()
        dt=Mock();dt.now.return_value=datetime(2026,12,2,12,tzinfo=timezone.utc)
        patch.object(l,'datetime',dt).start()
        patch.object(l,'candidate_fingerprint',return_value=dict(baseline_commit=self.cfg['candidate_commit'],baseline_tree=self.cfg['candidate_tree'],uncommitted=True,candidate_sha256='3'*64,harness_sha256='4'*64,remote_fetchability='UNVERIFIED')).start()
        # Any accidental real process or network activity makes these tests fail.
        self.spawn=patch('subprocess.Popen',side_effect=AssertionError('external process forbidden')).start()
        self.fetch=patch('urllib.request.urlopen',side_effect=AssertionError('network forbidden')).start()

    def execute(self,experiment='nominal',**kwargs):
        with patch.object(signal,'signal'),patch.object(signal,'getsignal',return_value=signal.SIG_DFL):
            return l.Lifecycle(self.b,self.f.lock,experiment,synthetic=True,**kwargs).execute()

    def test_nominal_synthetic_never_runtime_pass(self):
        e=self.execute()
        self.assertEqual(e['record_kind'],'fixture');self.assertEqual(e['outcome'],'UNVERIFIED')
        self.assertEqual(e['execution']['runtime_qualification'],'NOT_RUN')
        self.assertEqual([t['state'] for t in e['execution']['transitions']],['PREFLIGHT','ADMITTED','PROVISIONING','CREATED','OWNERSHIP_VERIFIED','READY','TESTING','CLEANUP','CLEANED'])
        self.spawn.assert_not_called();self.fetch.assert_not_called()

    def test_admission_before_acquisition_and_creation(self):
        self.execute()
        self.assertLess(self.b.order.index('probe'),self.b.order.index('acquire'))
        self.assertLess(self.b.order.index('acquire'),self.b.order.index('create'))
        self.assertGreaterEqual(len(self.b.data['admissions']),2)

    def test_low_memory_blocks_acquisition_not_offline_implementation(self):
        self.b.observation['available_memory_bytes']=9*r.GIB
        e=self.execute()
        self.assertNotIn('acquire',self.b.order);self.assertNotIn('create',self.b.order)
        self.assertEqual(e['reason_code'],'admission_blocked')
        self.assertEqual([t['state'] for t in e['lifecycle_transitions']],['CONFIGURED','TEARDOWN_REQUESTED','DELETED'])

    def test_admission_rechecked_before_creation(self):
        def acquisition(lock):
            self.b.order.append('acquire')
            self.b.observation['available_memory_bytes']=9*r.GIB
        self.b.acquire=acquisition
        e=self.execute();self.assertNotIn('create',self.b.order);self.assertEqual(e['outcome'],'FAIL')

    def test_expected_readiness_failure_retains_failed_child(self):
        e=self.execute('readiness-failure')
        self.assertEqual(e['outcome'],'FAIL');self.assertTrue(e['execution']['expected_recovery_verified'])
        self.assertIn('api',self.b.order)
        self.assertIn('api-ready',[x['operation'] for x in e['execution']['commands']])
        self.assertTrue(e['cleanup']['verified_absent'])
        self.assertEqual([t['state'] for t in e['lifecycle_transitions']],['CONFIGURED','CREATED','TEARDOWN_REQUESTED','DELETED'])

    def test_native_cleanup_timestamps_follow_actual_transition_order(self):
        e=self.execute();e['outcome']='PASS'
        e['started_at']='2026-12-03T04:51:00.000000Z'
        e['finished_at']='2026-12-03T04:51:44.000000Z'
        times=['2026-12-03T04:51:00.918423Z','2026-12-03T04:51:20.371677Z','2026-12-03T04:51:40.301993Z','2026-12-03T04:51:42.308701Z','2026-12-03T04:51:43.259374Z']
        for transition,observed in zip(e['lifecycle_transitions'],times):transition['observed_at']=observed
        e['cleanup'].update(started_at='2026-12-03T04:51:42.310339Z',finished_at='2026-12-03T04:51:43.257678Z')
        for sample,observed in zip(e['resource_samples'],[times[0],times[2],times[4]]):sample['observed_at']=observed
        for case in e['tests']:case.update(started_at=times[0],finished_at=times[4])
        self.assertIsNone(c.validate_lifecycle_fields(e,{'observations.json':{}},self.cfg))
        e['cleanup']['finished_at']='2026-12-03T04:51:43.300000Z'
        with self.assertRaisesRegex(c.Invalid,'cleanup/transition chronology mismatch'):
            c.validate_lifecycle_fields(e,{'observations.json':{}},self.cfg)

    def test_failure_path_cleanup_chronology_is_still_enforced(self):
        e=self.execute('readiness-failure')
        e['cleanup']['finished_at']='2026-12-02T12:00:01Z'
        e['finished_at']='2026-12-02T12:00:02Z'
        with self.assertRaisesRegex(c.Invalid,'cleanup/transition chronology mismatch'):
            c.validate_lifecycle_fields(e,{'observations.json':{}},self.cfg)

    def test_finalization_failure_keeps_only_unverified_draft_and_sanitized_error(self):
        with patch.object(l,'bundle',side_effect=c.Invalid('private output path')):
            with self.assertRaisesRegex(c.Invalid,'evidence finalization failed'):self.execute()
        self.assertFalse((self.evidence/'run.json').exists())
        self.assertEqual(json.loads((self.evidence/'incomplete.json').read_text())['outcome'],'UNVERIFIED')
        detail=json.loads((self.evidence/'finalization-error.json').read_text())
        self.assertEqual(detail['operation'],'evidence-finalization')
        self.assertNotIn('private output path',json.dumps(detail))

    def test_failure_detail_is_sanitized_and_located(self):
        def fail(_lock):
            raise c.Invalid('private path must not be copied')
        self.b.acquire=fail
        e=self.execute()
        detail=e['execution']['failure_detail']
        self.assertEqual(detail['category'],'Invalid')
        self.assertEqual(detail['operation'],'pre-execution')
        self.assertTrue(detail['source'].startswith('integration/tests/test_lifecycle.py:'))
        self.assertNotIn('private path',json.dumps(e))

    def test_readiness_recovery_rejects_missing_probe(self):
        e=self.execute('readiness-failure')
        e['execution']['commands']=[x for x in e['execution']['commands'] if x['operation']!='api-ready']
        with self.assertRaisesRegex(c.Invalid,'readiness injection lacks successful API probe'):
            l.validate_execution_fields(e,self.cfg)

    def test_controlled_signal_targets_only_current_process(self):
        def interrupt(pid,sig):
            self.assertEqual(pid,os.getpid());self.assertEqual(sig,signal.SIGTERM)
            self.b.executor.signal(sig,None)
        e=self.execute('interruption',interrupt=interrupt)
        self.assertEqual(e['reason_code'],'injected_interruption');self.assertTrue(e['execution']['expected_recovery_verified'])

    def test_failed_cleanup_never_passes_expected_failure(self):
        self.b.cleanup_ok=False
        e=self.execute('readiness-failure')
        self.assertFalse(e['execution']['expected_recovery_verified']);self.assertEqual(self.b.data['state'],'CLEANUP_UNVERIFIED')

    def test_missing_cleanup_rejected(self):
        e=self.execute();del e['cleanup']
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_false_fixture_pass_rejected(self):
        e=self.execute();e['outcome']='PASS'
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_missing_execution_record_rejected(self):
        e=self.execute();del e['execution']
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_candidate_fingerprint_mismatch(self):
        e=self.execute();e['execution']['candidate']['baseline_commit']='f'*40
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_false_recovery_rejected(self):
        e=self.execute();e['execution']['expected_recovery_verified']=True
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_missing_mandatory_case(self):
        e=self.execute();e['tests'].pop()
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_tampered_artifact(self):
        e=self.execute();(self.evidence/'observations.json').write_text('tampered')
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_invalid_lifecycle_transition(self):
        self.b.initialize()
        with self.assertRaises(c.Invalid):self.b.transition('READY')

    def test_invalid_failure_injection(self):
        with self.assertRaises(c.Invalid):l.Lifecycle(self.b,self.f.lock,'arbitrary')

    def test_kind_configuration_scope(self):
        node=next(e for e in self.f.lock['dependencies'] if e['name']=='node')
        config=l.kind_configuration(self.cfg,node)
        self.assertEqual(len(config['nodes']),1);self.assertEqual(config['networking']['apiServerAddress'],'127.0.0.1')
        self.assertEqual(config['networking']['apiServerPort'],0);self.assertFalse(config['networking']['disableDefaultCNI'])
        self.assertEqual(config['nodes'][0]['image'],'docker.io/kindest/node@'+node['digest'])
        self.assertNotIn('extraMounts',config['nodes'][0]);self.assertNotIn('extraPortMappings',config['nodes'][0])

    def test_dedicated_context_and_minimal_environment(self):
        env=self.b.env
        self.assertEqual(env['DOCKER_CONTEXT'],'aegis-m2-local')
        self.assertEqual(env['KUBECONFIG'],self.cfg['kubeconfig'])
        self.assertNotIn('AWS_SECRET_ACCESS_KEY',env);self.assertNotIn('DOCKER_HOST',env)
        self.b.tools['kubectl'] = '/synthetic/kubectl'
        self.assertIn('--context',self.b.kube_argv('get','node','owned'))

    def test_operational_context_rejected(self):
        for key,value in [('context','home-k3s'),('cluster_name','aegis-dev'),('kubeconfig','/home/user/.kube/config'),('docker_context','default')]:
            cfg=dict(self.cfg,**{key:value})
            with self.assertRaises(c.Invalid):l.Backend(cfg,self.f.root,self.evidence/'journal')

    def test_unsupported_nondefault_context_rejected(self):
        cfg=dict(self.cfg,docker_context='some-other-daemon')
        with self.assertRaises(c.Invalid):l.Backend(cfg,self.f.root,self.evidence/'journal')

    def test_missing_runtime_authorization_never_spawns(self):
        config=self.f.root/'input.json';r.write_private(config,self.cfg)
        with self.assertRaises(c.Invalid):l.main(['run','--config',str(config),'--root',str(self.f.root),'--record',str(self.evidence/'record')])
        self.spawn.assert_not_called()

    def test_lock_mismatch_blocks_runtime(self):
        self.b.config['lock_sha256']='0'*64
        e=self.execute();self.assertNotIn('acquire',self.b.order);self.assertEqual(e['reason_code'],'admission_blocked')

    def test_new_directory_collision_rejected(self):
        Path(self.cfg['run_dir']).mkdir(mode=0o700)
        with self.assertRaises(c.Invalid):self.b.initialize()

    def test_context_mirror_contains_no_credentials(self):
        self.b.initialize()
        files=list((self.evidence/'control/.docker').rglob('*'))
        self.assertEqual([p.name for p in files if p.is_file()],['meta.json'])
        text=next(p for p in files if p.is_file()).read_text();self.assertNotIn('auths',text)


class ResourceTest(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.raw=dict(available_memory_bytes=12*r.GIB,scratch_available_bytes=20*r.GIB,docker_available_disk_bytes=20*r.GIB,scratch_backing_sha256='a'*64,docker_backing_sha256='a'*64)
        self.s=r.Sampler(lambda:deepcopy(self.raw),dict(max_incremental_disk_bytes=9*r.GIB,reserve_disk_bytes=3*r.GIB),clock=lambda:self.now)
        self.s.take('pre-acquisition')

    def test_shared_disk_not_double_counted(self):
        self.raw['scratch_available_bytes']-=r.GIB;self.raw['docker_available_disk_bytes']-=r.GIB
        self.assertEqual(self.s.take('post-image')['incremental_disk_bytes'],r.GIB)

    def test_separate_disk_consumption_added(self):
        self.raw.update(docker_backing_sha256='b'*64,scratch_available_bytes=19*r.GIB,docker_available_disk_bytes=19*r.GIB)
        self.assertEqual(self.s.take('post-image')['incremental_disk_bytes'],2*r.GIB)

    def test_disk_ceiling_stops(self):
        self.raw['scratch_available_bytes']=10*r.GIB
        with self.assertRaises(c.Invalid):self.s.take('interval')

    def test_reserve_stops(self):
        self.raw['docker_available_disk_bytes']=2*r.GIB
        with self.assertRaises(c.Invalid):self.s.take('interval')

    def test_memory_pressure_has_distinct_runtime_grace(self):
        self.raw['available_memory_bytes']=r.GIB
        self.s.take('interval');self.now=29;self.s.take('interval');self.now=30
        with self.assertRaises(c.Invalid):self.s.take('interval')

    def test_pressure_recovery_resets_grace(self):
        self.raw['available_memory_bytes']=r.GIB;self.s.take('interval')
        self.now=20;self.raw['available_memory_bytes']=8*r.GIB;self.s.take('interval')
        self.now=40;self.raw['available_memory_bytes']=r.GIB;self.s.take('interval')

    def test_peak_is_explicitly_sampled_and_recovery_signed(self):
        self.raw['available_memory_bytes']=10*r.GIB;self.s.take('interval')
        self.raw['available_memory_bytes']=13*r.GIB;self.s.take('post-cleanup')
        summary=self.s.summary();self.assertEqual(summary['peak_sampled_memory_bytes'],2*r.GIB)
        self.assertFalse(summary['true_peak_known']);self.assertEqual(summary['final_memory_delta_bytes'],r.GIB)

    def test_workload_deadline_preserves_cleanup(self):
        self.now=1501
        with self.assertRaises(c.Invalid):self.s.take('interval')
        self.s.take('pre-cleanup',enforce=False)

    def test_sampler_reentrancy_guard(self):
        self.s.probe=lambda:(self.s.tick() or deepcopy(self.raw))
        self.now=8;self.s.take('interval')
        self.assertEqual(len(self.s.samples),2)


class BackendGuardTest(unittest.TestCase):
    def setUp(self):
        f=fixtures.ContractsTest();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        config=dict(f.cfg,docker_context='aegis-m2-local',test_selection=list(c.LIFECYCLE_TESTS))
        # Reuse the fixture's private run directory only after testing initialization separately.
        self.out=f.root/'evidence';self.out.mkdir(mode=0o700)
        Path(config['run_dir']).chmod(0o700)
        self.b=l.Backend(config,f.root,self.out/'journal.json')
        self.b.tools.update(kind='/synthetic/kind',kubectl='/synthetic/kubectl')
        self.b.save()
        ctx=self.out/'control/.docker/contexts/meta'/__import__('hashlib').sha256(b'aegis-m2-local').hexdigest()
        r.private_dir(ctx);r.write_private(ctx/'meta.json',dict(Name='aegis-m2-local',Endpoints=dict(docker=dict(Host=config['docker_endpoint']))))
        self.spawn=patch('subprocess.Popen',side_effect=AssertionError('external process forbidden'));self.spawn.start();self.addCleanup(self.spawn.stop)
        self.b.data['state']='CLEANUP'
        self.b.data['provision']=dict(creation_attempted=False,api_port_observed=False,api_port=None,run_id=config['run_id'],pre_absent=True,pre_ids=[],pre_volume_hashes=[],image_id='sha256:'+'f'*64,started_at=STAMP,node_id=None,volumes=[])
        self.node=dict(id='a'*64,name='/'+config['cluster_name']+'-control-plane',image='sha256:'+'f'*64,created='2026-12-02T12:00:01Z',labels={'io.x-k8s.kind.cluster':config['cluster_name'],'io.x-k8s.kind.role':'control-plane'},volumes=[dict(Type='volume',Name='b'*64)],ports={})
        self.b.nodes=Mock(return_value=['a'*64]);self.b.inspect_node=Mock(side_effect=lambda id:deepcopy(self.node))

    def test_partial_provisioning_ownership_without_namespace(self):
        node=self.b.owned_node();self.assertEqual(node['id'],'a'*64)
        self.assertEqual(self.b.data['provision']['node_id'],'a'*64)
        self.assertIsNone(self.b.data['identity'])

    def test_preexisting_node_discovery_empty_never_inspects(self):
        self.b.docker=Mock(return_value=b'');self.b.inspect_node=Mock()
        self.assertEqual(self.b.preexisting_nodes(),[])
        self.b.inspect_node.assert_not_called()
        self.assertIn('json (.Label "io.x-k8s.kind.cluster")',self.b.docker.call_args.args[-1])

    def test_preexisting_node_discovery_retains_unrelated_and_multiple(self):
        entries=[dict(id='a'*64,cluster='cogniflow-module1-qualification'),dict(id='b'*64,cluster='dev-kind')]
        self.b.docker=Mock(return_value=b'\n'.join(json.dumps(x).encode() for x in entries)+b'\n')
        self.assertEqual(self.b.preexisting_nodes(),entries)
        self.b.docker=Mock(return_value=json.dumps(entries[0]).encode()+b'\n')
        self.assertEqual(self.b.preexisting_nodes(),entries[:1])

    def test_preexisting_node_discovery_failure_and_malformed_metadata(self):
        self.b.docker=Mock(side_effect=r.CommandFailure('docker ps failed'))
        with self.assertRaises(r.CommandFailure):self.b.preexisting_nodes()
        self.b.docker=Mock(return_value=b'{"id":"short","cluster":"dev-kind"}\n')
        with self.assertRaisesRegex(c.Invalid,'invalid preexisting node metadata'):self.b.preexisting_nodes()

    def test_owned_node_zero_skips_inspection_and_disappearance_fails(self):
        self.b.nodes=Mock(return_value=[]);self.b.inspect_node=Mock()
        self.assertIsNone(self.b.owned_node());self.b.inspect_node.assert_not_called()
        self.b.nodes.return_value=['a'*64];self.b.inspect_node.side_effect=r.CommandFailure('resource disappeared')
        with self.assertRaises(r.CommandFailure):self.b.owned_node()

    def test_node_inspection_failure_does_not_authorize_cleanup(self):
        self.b.binding=Mock(return_value={});self.b.docker=Mock()
        self.b.inspect_node=Mock(side_effect=r.CommandFailure('inspect failed'))
        self.assertFalse(self.b.cleanup()['verified_absent'])
        self.b.docker.assert_not_called()

    def test_name_alone_never_authorizes_cleanup(self):
        self.b.data['provision']=None
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_wrong_image_rejected(self):
        self.node['image']='sha256:'+'0'*64
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_preexisting_container_rejected(self):
        self.b.data['provision']['pre_ids']=['a'*64]
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_old_creation_time_rejected(self):
        self.node['created']='2026-12-01T12:00:00Z'
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_wrong_labels_rejected(self):
        self.node['labels']['io.x-k8s.kind.cluster']='home-k3s'
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_replaced_node_rejected(self):
        self.b.data['provision']['node_id']='c'*64
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_preexisting_volume_rejected(self):
        import hashlib
        self.b.data['provision']['pre_volume_hashes']=[hashlib.sha256(('b'*64).encode()).hexdigest()]
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_named_volume_rejected(self):
        self.node['volumes'][0]['Name']='unrelated-volume'
        with self.assertRaises(c.Invalid):self.b.owned_node()

    def test_daemon_mismatch_before_mutation(self):
        facts=dict(id='wrong',os='linux',arch='x86_64',kernel=os.uname().release,name=os.uname().nodename)
        self.b.invoke=Mock(return_value=json.dumps(facts).encode())
        with self.assertRaises(c.Invalid):self.b.binding()
        self.assertEqual(self.b.invoke.call_args.args[0],'daemon-identity')

    def test_cleanup_daemon_failure_never_deletes(self):
        self.b.binding=Mock(side_effect=c.Invalid('daemon mismatch'));self.b.docker=Mock()
        result=self.b.cleanup();self.assertFalse(result['verified_absent']);self.b.docker.assert_not_called()

    def test_cleanup_idempotent_after_absence(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[]);self.b.docker=Mock(return_value=b'')
        self.b.data['provision']['volumes']=[]
        first=self.b.cleanup();second=self.b.cleanup()
        self.assertTrue(first['verified_absent']);self.assertTrue(second['verified_absent'])
        self.assertFalse(Path(self.b.config['run_dir']).exists())

    def test_empty_partial_network_discovery_passes_without_inspect(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[]);self.b.docker=Mock(return_value=b'')
        self.b.data['provision'].update(network_pre_absent=True,volumes=[])
        self.assertTrue(self.b.cleanup()['verified_absent'])
        ops=[x.args[0] for x in self.b.docker.call_args_list]
        self.assertIn('partial-network-discovery',ops);self.assertNotIn('owned-network-identity',ops)
        query=next(x.args for x in self.b.docker.call_args_list if x.args[0]=='partial-network-discovery')
        self.assertEqual(query.count('--filter'),1)

    def test_multiple_partial_networks_never_inspected_or_deleted(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[])
        self.b.data['provision'].update(network_pre_absent=True,volumes=[])
        self.b.docker=Mock(side_effect=lambda op,*args:('a'*64+'\n'+'b'*64+'\n').encode() if op=='partial-network-discovery' else b'')
        self.assertFalse(self.b.cleanup()['verified_absent'])
        ops=[x.args[0] for x in self.b.docker.call_args_list]
        self.assertNotIn('owned-network-identity',ops);self.assertNotIn('owned-network-remove',ops)

    def test_single_owned_network_inspected_then_removed(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[])
        self.b.data['provision'].update(network_pre_absent=True,volumes=[])
        nid='b'*64
        obj=dict(id=nid,name=self.b.config['cluster_name'],labels={l.OWNER:self.b.config['run_id']},containers={},created='2026-12-02T12:00:01Z')
        def docker(op,*args):
            if op in {'partial-network-discovery','owned-network-discovery'}:return (nid+'\n').encode()
            if op=='owned-network-identity':return json.dumps(obj).encode()
            return b''
        self.b.docker=Mock(side_effect=docker)
        self.assertTrue(self.b.cleanup()['verified_absent'])
        self.assertIn('owned-network-remove',[x.args[0] for x in self.b.docker.call_args_list])

    def test_failed_network_inspect_never_deletes(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[])
        self.b.data['provision'].update(network_pre_absent=True,volumes=[])
        nid='b'*64
        def docker(op,*args):
            if op in {'partial-network-discovery','owned-network-discovery'}:return (nid+'\n').encode()
            if op=='owned-network-identity':raise r.CommandFailure('inspect failed')
            return b''
        self.b.docker=Mock(side_effect=docker)
        self.assertFalse(self.b.cleanup()['verified_absent'])
        self.assertNotIn('owned-network-remove',[x.args[0] for x in self.b.docker.call_args_list])

    def test_partial_cleanup_removes_only_verified_id(self):
        self.b.binding=Mock(return_value={})
        self.b.nodes=Mock(side_effect=[['a'*64],[]])
        self.b.docker=Mock(return_value=b'')
        result=self.b.cleanup()
        self.assertTrue(result['verified_absent'])
        self.assertIn(('owned-node-remove','rm','--force','--volumes','a'*64),[x.args for x in self.b.docker.call_args_list])

    def test_residual_node_prevents_cleanup_pass(self):
        self.b.binding=Mock(return_value={});self.b.docker=Mock(return_value=b'')
        result=self.b.cleanup();self.assertFalse(result['verified_absent']);self.assertTrue(result['residual_resources'])

    def test_cleanup_rejects_node_ownership_before_remove(self):
        self.node['image']='sha256:'+'0'*64
        self.b.binding=Mock(return_value={});self.b.docker=Mock(return_value=b'')
        self.assertFalse(self.b.cleanup()['verified_absent']);self.b.docker.assert_not_called()

    def test_kubeconfig_symlink_rejected_without_execution(self):
        Path(self.b.config['kubeconfig']).symlink_to(self.f.root/'unrelated')
        self.b.invoke=Mock()
        with self.assertRaises(c.Invalid):self.b.kubeconfig_identity()
        self.b.invoke.assert_not_called()

    def test_kubeconfig_plugin_rejected_without_execution(self):
        p=Path(self.b.config['kubeconfig']);p.write_text('exec: unsafe\n');p.chmod(0o600)
        self.b.invoke=Mock()
        with self.assertRaises(c.Invalid):self.b.kubeconfig_identity()
        self.b.invoke.assert_not_called()

    def test_dependency_checksum_failure_before_execution(self):
        private=r.private_dir(self.f.root/'bin')
        self.b.run=self.f.root
        self.b.admit=Mock()
        self.b.data['state']='ADMITTED'
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        response.geturl.return_value='https://github.com/kubernetes-sigs/kind/releases/download/v0.32.0/kind-linux-amd64'
        response.read.side_effect=[b'not the pinned executable',b'']
        with patch('urllib.request.urlopen',return_value=response):
            with self.assertRaisesRegex(c.Invalid,'checksum mismatch'):self.b.acquire(self.f.lock)
        self.assertFalse((private/'kind').stat().st_mode&0o111)
        self.assertEqual(self.b.executor.records,[])

    def test_stale_admission_rejected_before_mutating_execution(self):
        self.b.data['state']='PROVISIONING'
        self.b.data['admissions']=[self.f.resources]
        self.b.executor.run=Mock()
        with self.assertRaises(c.Invalid):self.b.invoke('kind-create',['/synthetic/kind'])
        self.b.executor.run.assert_not_called()

    def test_wrong_lifecycle_state_rejected_before_mutation(self):
        self.b.executor.run=Mock()
        with self.assertRaises(c.Invalid):self.b.invoke('node-pull',['/usr/bin/docker','pull','immutable'])
        self.b.executor.run.assert_not_called()

    def kubeconfig_fixture(self):
        name=self.b.config['context']
        path=Path(self.b.config['kubeconfig']);path.write_text('    certificate-authority-data: Y2E=\n');path.chmod(0o600)
        self.b.data['provision']['node_id']='a'*64
        return dict(**{'current-context':name},contexts=[dict(name=name,context=dict(cluster=name,user=name))],clusters=[dict(name=name,cluster={'server':'https://127.0.0.1:6443','certificate-authority-data':'DATA+OMITTED'})],users=[dict(name=name,user={'client-certificate-data':'REDACTED','client-key-data':'REDACTED'})])

    def test_generated_kubeconfig_identity_projection(self):
        import hashlib
        view=self.kubeconfig_fixture();self.b.invoke=Mock(return_value=json.dumps(view).encode())
        identity=self.b.kubeconfig_identity()
        self.assertEqual(identity['ca_sha256'],hashlib.sha256(b'ca').hexdigest())
        self.assertEqual(identity['context'],self.b.config['context'])

    def test_kubeconfig_json_plugin_rejected_even_with_yaml_spacing(self):
        view=self.kubeconfig_fixture();view['users'][0]['user']={'exec':{'command':'unsafe'}}
        self.b.invoke=Mock(return_value=json.dumps(view).encode())
        with self.assertRaises(c.Invalid):self.b.kubeconfig_identity()

    def test_kubeconfig_remote_endpoint_rejected(self):
        view=self.kubeconfig_fixture();view['clusters'][0]['cluster']['server']='https://remote.example:6443'
        self.b.invoke=Mock(return_value=json.dumps(view).encode())
        with self.assertRaises(c.Invalid):self.b.kubeconfig_identity()

    def test_kubeconfig_context_references_rejected(self):
        view=self.kubeconfig_fixture();view['contexts'][0]['context']['cluster']='dev-kind'
        self.b.invoke=Mock(return_value=json.dumps(view).encode())
        with self.assertRaises(c.Invalid):self.b.kubeconfig_identity()

    def test_ownership_namespace_mismatch_before_requested_operation(self):
        self.b.data['state']='TESTING'
        identity=dict(self.f.identity,docker_context='aegis-m2-local')
        self.b.data['identity']=identity;self.b.data['owner_uid']='expected-owner'
        self.b.binding=Mock();self.b.owned_node=Mock(return_value=self.node)
        self.b.kubeconfig_identity=Mock(return_value={k:v for k,v in identity.items() if k!='kube_system_uid'})
        self.b.invoke=Mock(side_effect=[json.dumps({'metadata':{'uid':identity['kube_system_uid']}}).encode(),json.dumps({'metadata':{'uid':'wrong-owner','labels':{l.OWNER:self.b.config['run_id']}}}).encode()])
        with self.assertRaises(c.Invalid):self.b.kube('stable-identity','get','node',self.b.config['cluster_name']+'-control-plane','-o','json')
        self.assertEqual([call.args[0] for call in self.b.invoke.call_args_list],['kube-system-identity','owner-identity'])

    def test_unknown_partial_api_listener_prevents_cleanup_pass(self):
        self.b.binding=Mock(return_value={});self.b.nodes=Mock(return_value=[]);self.b.docker=Mock(return_value=b'')
        self.b.data['provision']['creation_attempted']=True
        result=self.b.cleanup()
        self.assertFalse(result['verified_absent']);self.assertFalse(result['api_listener_closed'])

    def test_context_endpoint_change_rejected_before_daemon_contact(self):
        import hashlib
        ctx=self.out/'control/.docker/contexts/meta'/hashlib.sha256(b'aegis-m2-local').hexdigest()/'meta.json'
        r.write_private(ctx,dict(Name='aegis-m2-local',Endpoints=dict(docker=dict(Host='tcp://unsafe:2375'))))
        self.b.invoke=Mock()
        with self.assertRaises(c.Invalid):self.b.binding()
        self.b.invoke.assert_not_called()


class FakePipe(io.BytesIO):
    def fileno(self):return 10


class FakeSelector:
    def __init__(self):self.entries={}
    def __enter__(self):return self
    def __exit__(self,*args):return False
    def register(self,file,event):self.entries[10]=Mock(fd=10,fileobj=file)
    def unregister(self,file):self.entries={}
    def get_map(self):return self.entries
    def select(self,timeout):return [(v,None) for v in self.entries.values()]


class ExecutorTest(unittest.TestCase):
    def make(self,chunks,clock=lambda:0):
        p=Mock(pid=99887766,stdout=FakePipe(),stdin=io.BytesIO(),returncode=0)
        p.poll.return_value=None
        popen=Mock(return_value=p)
        runner=r.Executor({'PATH':'/usr/bin:/bin'},clock=clock,popen=popen)
        stack=[patch.object(r.selectors,'DefaultSelector',FakeSelector),patch.object(os,'set_blocking'),patch.object(os,'read',side_effect=chunks),patch.object(os,'killpg')]
        for item in stack:item.start();self.addCleanup(item.stop)
        return runner,p,popen

    def test_fixed_argv_no_shell(self):
        runner,p,spawn=self.make([b'bounded',b''])
        self.assertEqual(runner.run('synthetic',['/synthetic/tool','literal;$(data)']),b'bounded')
        self.assertFalse(spawn.call_args.kwargs['shell']);self.assertTrue(spawn.call_args.kwargs['start_new_session'])
        with patch.object(subprocess,'Popen',side_effect=r.CommandFailure('mocked launcher')) as guard:
            with self.assertRaises(r.CommandFailure):r.Executor({}).run('synthetic',['/synthetic/tool'])
            guard.assert_called_once()

    def test_timeout_kills_only_own_process_group(self):
        ticks=iter([0,100,100])
        runner,p,_=self.make([],clock=lambda:next(ticks))
        with self.assertRaises(r.CommandFailure):runner.run('synthetic',['/synthetic/tool'],timeout=1)
        os.killpg.assert_called_once_with(99887766,signal.SIGKILL)
        self.assertTrue(runner.records[0]['timed_out'])

    def test_output_overflow_rejected(self):
        runner,_,_=self.make([b'x'*(r.LIMIT+1)])
        with self.assertRaises(r.CommandFailure):runner.run('synthetic',['/synthetic/tool'])
        self.assertTrue(runner.records[0]['truncated'])

    def test_nonzero_exit_rejected(self):
        runner,p,_=self.make([b'']);p.returncode=2
        with self.assertRaises(r.CommandFailure):runner.run('synthetic',['/synthetic/tool'])

    def test_interrupt_terminates_own_child(self):
        runner,_,_=self.make([b''])
        with self.assertRaises(r.Interrupted):runner.run('synthetic',['/synthetic/tool'],tick=lambda:runner.signal(signal.SIGTERM,None))
        self.assertTrue(runner.records[0]['interrupted']);os.killpg.assert_called_once()

    def test_invalid_timeout_or_relative_executable(self):
        runner,_,spawn=self.make([])
        for argv,timeout in [(['tool'],1),(['/synthetic/tool'],0),(['/synthetic/tool'],721)]:
            with self.assertRaises(c.Invalid):runner.run('synthetic',argv,timeout=timeout)
        spawn.assert_not_called()


class DaemonBudgetTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.proc=self.root/'proc';self.group=self.root/'cgroup'
        (self.proc/'123').mkdir(parents=True);self.group.mkdir()
        (self.proc/'123/comm').write_text('dockerd\n');(self.proc/'123/cgroup').write_text('0::/\n')
        (self.group/'memory.max').write_text('max');(self.group/'memory.current').write_text('1024')
        (self.group/'memory.high').write_text('max')
        (self.group/'cpu.max').write_text('max 100000')
        (self.group/'cpuset.cpus.effective').write_text('0-11')

    def test_native_unlimited_still_uses_available_memory(self):
        self.assertEqual(r.daemon_budget(10*r.GIB,12,self.proc,self.group),(10*r.GIB,12))

    def test_finite_daemon_memory_capacity_is_not_host_capacity(self):
        (self.group/'memory.max').write_text(str(10*r.GIB))
        (self.group/'memory.current').write_text(str(3*r.GIB))
        self.assertEqual(r.daemon_budget(12*r.GIB,12,self.proc,self.group)[0],7*r.GIB)

    def test_cpu_quota_conservative_floor(self):
        (self.group/'cpu.max').write_text('350000 100000')
        self.assertEqual(r.daemon_budget(12*r.GIB,12,self.proc,self.group)[1],3)

    def test_effective_cpu_placement_limits_admission(self):
        (self.group/'cpuset.cpus.effective').write_text('2-3,7')
        self.assertEqual(r.daemon_budget(12*r.GIB,12,self.proc,self.group)[1],3)

    def test_finite_memory_high_limits_headroom(self):
        (self.group/'memory.current').write_text(str(3*r.GIB))
        (self.group/'memory.high').write_text(str(8*r.GIB))
        self.assertEqual(r.daemon_budget(12*r.GIB,12,self.proc,self.group)[0],5*r.GIB)

    def test_missing_daemon_limits_fail_closed(self):
        (self.group/'memory.max').unlink()
        with self.assertRaises(c.Invalid):r.daemon_budget(12*r.GIB,12,self.proc,self.group)

    def test_unknown_daemon_fails_closed(self):
        (self.proc/'123/comm').write_text('unrelated\n')
        with self.assertRaises(c.Invalid):r.daemon_budget(12*r.GIB,12,self.proc,self.group)

    def test_scratch_stat_rejects_symlinks(self):
        (self.root/'escape').symlink_to(self.proc)
        with self.assertRaises(c.Invalid):r.allocated_blocks(self.root)


class NodeImageIdentityTest(unittest.TestCase):
    def test_containerd_store_index_and_platform_ids(self):
        node=next(x for x in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies'] if x['name']=='node')
        receipt=c.load_json(c.ROOT/'locks/receipts/m21a'/('node-'+node['platform_digest'].split(':')[1]+'.json'))
        index=dict(id=node['digest'],digests=['kindest/node@'+node['digest']],os='linux',arch='amd64')
        platform=dict(id=node['platform_digest'],digests=index['digests'],os='linux',arch='amd64')
        self.assertNotEqual(index['id'],receipt['config']['digest'])
        self.assertEqual(l.validate_node_image_identity(node,receipt,index,platform),node['platform_digest'])
        with self.assertRaisesRegex(c.Invalid,'retrieved node identity mismatch'):
            l.validate_node_image_identity(node,receipt,index,dict(platform,id='sha256:'+'0'*64))


class AdditionalGuardsTest(unittest.TestCase):
    setUp = LifecycleTest.setUp
    execute = LifecycleTest.execute

    def test_unexpected_provisioning_exception_still_cleans_up(self):
        self.b.provision=Mock(side_effect=TypeError('synthetic internal error'))
        e=self.execute()
        self.assertEqual(e['outcome'],'FAIL');self.assertIn('cleanup',self.b.order)
        self.assertTrue(e['cleanup']['verified_absent'])

    def test_runtime_shaped_false_pass_missing_commands_rejected(self):
        e=self.execute();e['record_kind']='runtime';e['outcome']='PASS'
        e['execution'].update(synthetic=False,runtime_qualification='EXECUTED')
        with self.assertRaises(c.Invalid):l.validate_execution_evidence(e,self.evidence,self.cfg)

    def test_atomic_write_recovers_without_overwriting_stale_temp(self):
        target=self.evidence/'record.json'
        stale=target.with_name(target.name+'.new');stale.write_text('preserved stale record')
        r.write_private(target,dict(current=True))
        self.assertEqual(json.loads(target.read_text()),dict(current=True))
        self.assertEqual(stale.read_text(),'preserved stale record')

    def test_resume_retains_monotonic_clock_origin(self):
        self.b.initialize()
        original=self.b.origin
        resumed=l.Backend(self.cfg,self.f.root,self.evidence/'private.json')
        resumed.initialize(resume=True)
        self.assertEqual(resumed.origin,original)
        self.spawn.assert_not_called()

    def test_unobserved_interruption_cannot_pass_control(self):
        e=self.execute('interruption',interrupt=lambda pid,sig:None)
        self.assertFalse(e['execution']['expected_recovery_verified']);self.assertEqual(e['reason_code'],'lifecycle_failure')

    def test_candidate_changes_during_run_prevent_success(self):
        original=l.candidate_fingerprint()
        with patch.object(l,'candidate_fingerprint',side_effect=[original,dict(original,candidate_sha256='f'*64)]):
            e=self.execute()
        self.assertEqual(e['reason_code'],'candidate_changed_during_run')

    def test_docker_connection_override_rejected_before_binding(self):
        b=l.Backend(self.cfg,self.f.root,self.evidence/'unused')
        b.binding=Mock()
        with self.assertRaises(c.Invalid):b.docker('node-pull','pull','--host','unix:///wrong')
        b.binding.assert_not_called()

    def test_unsupported_kubernetes_operation_rejected_before_contact(self):
        b=l.Backend(self.cfg,self.f.root,self.evidence/'unused')
        b.binding=Mock()
        with self.assertRaises(c.Invalid):b.kube('unknown','get','secrets','--all-namespaces')
        with self.assertRaises(c.Invalid):b.kube('node-ready','--context','home-k3s')
        b.binding.assert_not_called()

    def test_owner_creation_cannot_install_another_manifest(self):
        b=l.Backend(self.cfg,self.f.root,self.evidence/'unused');b.binding=Mock()
        with self.assertRaises(c.Invalid):b.kube('owner-create','create','-f','-','-o','json',stdin=b'{"kind":"Secret"}')
        b.binding.assert_not_called()

    def test_independent_recovery_transitions(self):
        self.b.initialize();self.b.transition('PREFLIGHT');self.b.transition('ADMITTED');self.b.transition('PROVISIONING')
        self.b.initialize=Mock()
        result=l.recover(self.b)
        self.assertTrue(result['verified_absent']);self.assertEqual(self.b.data['state'],'CLEANED')
        self.assertEqual([x['state'] for x in self.b.data['transitions']][-3:],['FAILED','CLEANUP','CLEANED'])

    def test_recovery_after_cleaned_is_idempotent_stateful(self):
        self.execute();self.b.initialize=Mock()
        result=l.recover(self.b)
        self.assertTrue(result['verified_absent']);self.assertEqual(self.b.data['state'],'CLEANED')

    def test_creation_ledger_maximum_three_and_no_duplicate(self):
        for n in range(3):l.reserve_creation(self.f.root,str(n)*32)
        with self.assertRaises(c.Invalid):l.reserve_creation(self.f.root,'3'*32)
        with self.assertRaises(c.Invalid):l.reserve_creation(self.f.root,'1'*32)
        e=self.execute()
        self.assertNotIn('acquire',self.b.order)
        self.assertEqual(e['reason_code'],'admission_blocked')

    def test_creation_ledger_symlink_fails_closed(self):
        (self.f.root/'.m2-2b-creations.json').symlink_to(self.f.root/'missing')
        with self.assertRaises((c.Invalid,FileExistsError)):l.reserve_creation(self.f.root,'3'*32)

    def test_compressed_evidence_and_sidecar_integrity(self):
        self.execute()
        receipt=json.loads((self.evidence/'artifact-receipt.json').read_text())
        import hashlib,tarfile
        self.assertEqual(receipt['index_sha256'],hashlib.sha256((self.evidence/'artifacts.json').read_bytes()).hexdigest())
        with tarfile.open(self.evidence/'evidence.tar.gz') as t:
            self.assertEqual(t.getnames(),['observations.json','run.json'])
        self.assertEqual(receipt['upload_status'],'NOT_RUN')

    def test_compressed_evidence_limit_rejected(self):
        self.execute()
        with self.assertRaises(c.Invalid):l.bundle(self.evidence,1)
