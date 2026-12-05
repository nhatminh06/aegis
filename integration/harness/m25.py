"""M2.5 admission development on the qualified owned Flux/Cilium lifecycle."""
import argparse
import hashlib
import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path

from integration.harness import contracts as c, lifecycle as l, m23, m24
from integration.harness.runtime import CommandFailure, read_private, utc, write_private

CASES = [f'ADM-{n:02}' for n in range(1, 12)] + [f'SIG-{n:02}' for n in range(1, 10)]
PRIV = ('disallow-privileged-containers', 'privileged-containers')
LATEST = ('disallow-latest-tag', 'require-pinned-image')
SIGNATURE = ('verify-aegis-api-image', 'verify-aegis-api-signature')


def classify_response(code, text, policy=None, reason=None):
    """Network/API failure must never satisfy an expected admission denial."""
    if policy is None:
        return code == 0
    invalid = ('no such host', 'context deadline', 'i/o timeout', 'tls handshake',
               'certificate signed by unknown', 'failed calling webhook', 'connection refused',
               'manifest unknown', 'unauthorized: authentication required', 'toomanyrequests')
    return (code != 0 and not any(x in text.lower() for x in invalid) and
            all(x in text for x in policy) and
            ('denied' in text.lower() or 'blocked' in text.lower()) and
            (reason is None or reason.lower() in text.lower()))


class AdmissionBackend(m24.FluxBackend):
    allow_development_memory_exception = True
    allow_m25_resource_contract = True
    def __init__(self, *args, phase='development', **kwargs):
        super().__init__(*args, phase=phase, **kwargs)
        c.require(self.config.get('m25_resource_contract') == 'monitored-memory-v1',
                  'M2.5 monitored resource contract required')
        c.require(phase == 'development' or not self.config.get('development_resource_exception'),
                  'formal M2.5 memory exception forbidden')
        if self.config.get('development_resource_exception'):
            authority=json.loads(read_private(self.evidence.parent/'authorization-development-memory-20261205.json'))
            c.require(authority['memory_exception_authorized'] is True and authority['max_clusters']==1 and
                      authority['purpose']=='M2.5 replacement development only' and not authority['formal_authorized'],
                      'M2.5 development memory authorization mismatch')
        self.admission = dict(profile='M2.5', phase=phase, run_id=self.config['run_id'],
                              cases={x: dict(outcome='NOT_RUN', observations=[]) for x in CASES},
                              checkpoints=[], failures=[])
        self.current_case = None

    def save_admission(self):
        write_private(self.evidence/'m25-observations.json', self.admission)

    def reserve_creation(self):
        if self.phase == 'formal':
            gate=json.loads(read_private(self.evidence.parent/'formal-ready-consolidated-20261205.json'))
            auth=json.loads(read_private(self.evidence.parent/'authorization-consolidated-20261205.json'))
            c.require(auth['purpose']=='M2.5 consolidated completion' and auth['max_clusters']==5 and
                      auth['lifetime_seconds']==2100 and gate['static_pass'] is True and
                      gate['independent_review_pass'] is True and gate['candidate']==l.candidate_fingerprint(),
                      'M2.5 formal authorization or frozen candidate mismatch')
            c.require(not self.config.get('development_resource_exception'),'formal memory exception forbidden')
            for name in ('.m2-5-formal-20261205.json','.m2-5-formal-retry-20261205.json'):
                previous=read_private(self.root/name)
                c.require(hashlib.sha256(previous).hexdigest()==auth['historical_ledgers'][name],
                          'historical formal ledger changed')
                prior=Path(json.loads(previous)['evidence'])
                c.require(json.loads(read_private(prior/'private.json'))['cleanup']['verified_absent'] and
                          json.loads(read_private(prior/'independent-absence.json'))['verified_absent'],
                          'previous formal cleanup unverified')
            for name in ('.m2-5-development.json','.m2-5-development-replacement-20261205.json',
                         '.m2-5-development-additional-20261205.json','.m2-5-development-fast-20261205.json'):
                prior=Path(json.loads(read_private(self.root/name))['evidence'])
                c.require(json.loads(read_private(prior/'private.json'))['cleanup']['verified_absent'] and
                          json.loads(read_private(prior/'independent-absence.json'))['verified_absent'],
                          'prior M2.5 development cleanup unverified')
            ledger=self.root/'.m2-5-consolidated-20261205.json'
            attempts=json.loads(read_private(ledger)) if ledger.exists() else []
            c.require(type(attempts) is list and len(attempts)<5, 'M2.5 consolidated creation allowance exhausted')
            for attempt in attempts:
                prior=Path(attempt['evidence'])
                c.require(json.loads(read_private(prior/'private.json'))['cleanup']['verified_absent'] and
                          json.loads(read_private(prior/'independent-absence.json'))['verified_absent'],
                          'previous consolidated cleanup unverified')
            attempts.append(dict(run_id=self.config['run_id'],evidence=str(self.evidence),started_at=utc()))
            write_private(ledger,attempts)
            return
        auth=json.loads(read_private(self.evidence.parent/'authorization-fast-20261205.json'))
        c.require(auth['purpose']=='M2.5 fast runtime development only' and auth['max_clusters']==1 and
                  auth['lifetime_seconds']==2100 and not auth['formal_authorized'],'M2.5 fast runtime authorization mismatch')
        previous=read_private(self.root/'.m2-5-development.json')
        c.require(hashlib.sha256(previous).hexdigest()==auth['previous_ledger_sha256'],'historical development ledger changed')
        old=json.loads(previous)
        journal=json.loads(read_private(Path(old['evidence'])/'private.json'))
        absence=json.loads(read_private(Path(old['evidence'])/'independent-absence.json'))
        c.require(journal['state']=='CLEANED' and journal['cleanup']['verified_absent'] and absence['verified_absent'],
                  'previous M2.5 cleanup unverified')
        replacement=json.loads(read_private(self.root/'.m2-5-development-additional-20261205.json'))
        c.require(replacement['run_id']==auth['previous_run_id'],'previous additional ledger changed')
        prior=Path(replacement['evidence'])
        c.require(json.loads(read_private(prior/'private.json'))['cleanup']['verified_absent'] and
                  json.loads(read_private(prior/'independent-absence.json'))['verified_absent'],
                  'previous additional cleanup unverified')
        ledger=self.root/'.m2-5-development-fast-20261205.json'
        c.require(not ledger.exists(),'M2.5 fast runtime creation allowance exhausted')
        write_private(ledger,dict(run_id=self.config['run_id'],evidence=str(self.evidence),started_at=utc(),
                                 purpose='M2.5 fast runtime development only',max_clusters=1))

    def admit(self, lock):
        result = super().admit(lock)
        c.admit_dependencies(lock, 'M2.5')
        return result

    def probe(self):
        sample=super().probe()
        if self.data.get('node_uid') and self.data['state'] in {'OWNERSHIP_VERIFIED','READY','TESTING'}:
            # Query only safety fields; full Pod lists can exceed the command-output cap.
            self.kubeconfig_identity()
            events=self.docker('m25-memory-events','exec',self.data['provision']['node_id'],
                               'cat','/sys/fs/cgroup/memory.events').decode()
            counters=dict(line.split() for line in events.splitlines())
            c.require(all(k in counters and counters[k].isdecimal() for k in ('oom','oom_kill')) and
                      int(counters['oom'])==0 and int(counters['oom_kill'])==0,
                      'owned node cgroup memory event or monitoring failure')
            owner=json.loads(self.invoke('m25-health-owner',self.kube_argv('get','namespace',
                'm2-owner-'+self.config['run_id'],'-o','json'),sampled=False))
            c.require(owner['metadata']['uid']==self.data['owner_uid'] and
                      owner['metadata']['labels'].get(l.OWNER)==self.config['run_id'],'monitored owner changed')
            nodes=json.loads(self.invoke('m25-health-node',self.kube_argv('get','nodes','-o','json'),sampled=False))['items']
            c.require(len(nodes)==1 and nodes[0]['metadata']['uid']==self.data['node_uid'],'monitored node UID changed')
            conditions={x['type']:x['status'] for x in nodes[0]['status']['conditions']}
            c.require(all(conditions.get(k)=='False' for k in ('MemoryPressure','DiskPressure','PIDPressure')),
                      'owned node pressure or monitoring failure')
            reasons=self.invoke('m25-health-pod-oom',self.kube_argv('get','pods','-A','-o','jsonpath='+
                '{range .items[*]}{range .status.initContainerStatuses[*]}{.state.terminated.reason}{" "}{.lastState.terminated.reason}{" "}{end}'
                '{range .status.containerStatuses[*]}{.state.terminated.reason}{" "}{.lastState.terminated.reason}{" "}{end}'
                '{range .status.ephemeralContainerStatuses[*]}{.state.terminated.reason}{" "}{.lastState.terminated.reason}{" "}{end}{end}'),sampled=False)
            c.require(b'OOMKilled' not in reasons.split(), 'owned Pod OOM event')
        return sample

    def acquire(self, lock):
        super().acquire(lock)
        entry = next(x for x in lock['dependencies'] if x['name'] == 'kyverno-chart')
        # Reuse the verified chart receipt; check the bytes again before allocation.
        raw = Path(self.chart_source).read_bytes()
        c.require('sha256:'+hashlib.sha256(raw).hexdigest() == entry['digest'], 'Kyverno chart checksum mismatch')
        with open(self.run/'kyverno.tgz', 'xb') as stream:
            os.chmod(stream.name,0o600);stream.write(raw)
        self.render_kyverno(lock)

    def request(self, *args, obj=None, policy=None, reason=None):
        # checked_kube verifies daemon, node, CA/context and owner namespace before every mutation.
        self.checked_kube('m25-owner-check', 'get', 'namespace', 'm2-owner-'+self.config['run_id'], '-o', 'name')
        argv=self.kube_argv(*args)
        if policy:
            # The assertion process succeeds only for the intended real kubectl denial.
            # Preserve kubectl's actual exit code and response, rather than changing a command receipt.
            assertion=("import sys,json,subprocess; from integration.harness.m25 import classify_response; "
                "p=subprocess.run(sys.argv[1:],input=sys.stdin.buffer.read(),stdout=subprocess.PIPE,stderr=subprocess.STDOUT); "
                "s=p.stdout.decode('utf-8','replace'); print(json.dumps(dict(exit_code=p.returncode,response=s))); "
                "sys.exit(0 if classify_response(p.returncode,s,"+repr(policy)+","+repr(reason)+") else 1)")
            argv=['/usr/bin/python3','-B','-c',assertion,*argv]
        raw = self.invoke('m25-admission-assertion' if policy else 'm25-admission',argv,
                          stdin=json.dumps(obj).encode() if obj is not None else None,
                          timeout=60,allow_failure=True)
        record=self.executor.records[-1]
        response=json.loads(raw) if policy else dict(exit_code=record['exit_code'],response=raw.decode('utf-8','replace'))
        text=response['response']
        row = dict(operation=list(args), exit_code=response['exit_code'], response=text,
                   expected_policy=list(policy) if policy else None, expected_reason=reason,
                   observed_at=utc(), duration_ms=record['duration_ms'])
        passed = record['exit_code']==0 and classify_response(response['exit_code'],text,policy,reason)
        row['passed'] = passed
        if self.current_case:
            self.admission['cases'][self.current_case]['observations'].append(row)
        self.save_admission()
        c.require(passed, 'M2.5 unexpected admission response: '+str(self.current_case))
        return text

    def dry(self, obj, policy=None, reason=None, update=False):
        return self.request('replace' if update else 'create', '--dry-run=server', '-f', '-',
                            obj=obj, policy=policy, reason=reason)

    def pod(self, name, image=None, namespace=None, signed=False):
        probe = next(x for x in self.lock['dependencies'] if x['name'] == 'network-probe')
        return dict(apiVersion='v1', kind='Pod', metadata=dict(name=name,
            namespace=namespace or self.namespace, labels={l.OWNER:self.config['run_id'],'app':'aegis-api' if signed else 'm25-test'}),
            spec=dict(restartPolicy='Never', automountServiceAccountToken=False,
                      securityContext=dict(runAsNonRoot=True, runAsUser=65532,
                                           seccompProfile=dict(type='RuntimeDefault')),
                      containers=[dict(name='main', image=image or m23.pinned_image(probe),
                          imagePullPolicy='IfNotPresent', command=['sleep','1800'] if not signed else ['/aegis-api'],
                          securityContext=dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                                               capabilities=dict(drop=['ALL'])))]))

    def ensure_fixture(self, obj):
        kind,name,ns=obj['kind'],obj['metadata']['name'],obj['metadata']['namespace']
        obj['metadata'].setdefault('labels',{})[l.OWNER]=self.config['run_id']
        raw=self.checked_kube('m25-resume-fixture','-n',ns,'get',kind,name,'--ignore-not-found','-o','json')
        if not raw.strip():
            self.request('create','-f','-',obj=obj)
        observed=self.get(kind,name,ns)
        c.require(observed['metadata']['labels'].get(l.OWNER)==self.config['run_id'],'fixture owner changed')
        key=ns+'/'+kind+'/'+name
        identities=self.admission.setdefault('fixture_uids',{})
        c.require(key not in identities or identities[key]==observed['metadata']['uid'],'fixture UID changed')
        identities[key]=observed['metadata']['uid']
        spec=observed['spec']['template']['spec'] if kind=='Deployment' else observed['spec']
        expected=obj['spec']['template']['spec'] if kind=='Deployment' else obj['spec']
        c.require([(x['name'],x['image']) for x in spec['containers']]==
                  [(x['name'],x['image']) for x in expected['containers']],'resumed fixture image changed')
        self.save_admission()

    def get_pod(self, name, namespace=None):
        ns=namespace or self.namespace
        obj=self.get('pod',name,ns)
        expected=self.admission.get('fixture_uids',{}).get(ns+'/Pod/'+name)
        c.require(expected is None or obj['metadata']['uid']==expected,'fixture Pod UID changed')
        return obj

    def wait_pod(self, name, namespace=None):
        namespace = namespace or self.namespace
        self.checked_kube('m25-positive-readiness', '-n', namespace, 'wait', 'pod/'+name,
                          '--for=condition=Ready', '--timeout=120s', timeout=125)
        pod = self.get_pod(name, namespace)
        c.require(pod['status']['phase'] == 'Running' and
                  all(x['ready'] for x in pod['status']['containerStatuses']), 'positive Pod not running')
        return pod

    def ephemeral(self, name, image, privileged=False, persist=False, signed=False, suffix='test', policy=None, reason=None):
        ns = 'aegis-api' if signed else self.namespace
        obj = self.get_pod(name, ns)
        container = dict(name='debug-'+suffix, image=image, imagePullPolicy='IfNotPresent',
                         command=['/aegis-api'] if signed else ['sleep','5'],
                         securityContext=dict(privileged=privileged, allowPrivilegeEscalation=privileged,
                             runAsNonRoot=True, runAsUser=65532, capabilities=dict(drop=['ALL'])))
        existing=[x for x in obj['spec'].get('ephemeralContainers',[]) if x['name']==container['name']]
        if existing:
            c.require(persist and len(existing)==1 and
                      all(existing[0].get(k)==container[k] for k in ('name','image','command','imagePullPolicy')) and
                      all(existing[0].get('securityContext',{}).get(k)==v for k,v in container['securityContext'].items()),
                      'resumed ephemeral container differs from owned fixture')
        else:
            obj['spec'].setdefault('ephemeralContainers', []).append(container)
            args = ['replace', '--raw', '/api/v1/namespaces/'+ns+'/pods/'+name+'/ephemeralcontainers']
            if not persist:
                args[-1] += '?dryRun=All'
            self.request(*args, '-f', '-', obj=obj, policy=policy, reason=reason)
        observed = self.get_pod(name, ns)
        found = any(x['name'] == container['name'] for x in observed['spec'].get('ephemeralContainers', []))
        c.require(found == persist, 'ephemeral persisted state mismatch')
        if persist:
            deadline = time.monotonic()+60
            while True:
                statuses = self.get_pod(name, ns)['status'].get('ephemeralContainerStatuses', [])
                states = [x['state'] for x in statuses if x['name'] == container['name']]
                if states and ('running' in states[0] or states[0].get('terminated', {}).get('exitCode') == 0):
                    break
                c.require(time.monotonic() < deadline, 'pinned ephemeral container did not start')
                time.sleep(1)
            self.admission['cases'][self.current_case]['observations'].append(dict(ephemeral_started=True, name=container['name']))

    def render_kyverno(self, lock):
        entries = {x['name']:x for x in lock['dependencies']}
        settings = ['-f',str(c.ROOT/'composition/kyverno-values.yaml')]
        expected=c.load_json(c.ROOT/'locks/receipts/m25/kyverno-render.json')
        c.require(expected['helm_version']==entries['helm']['version'] and
                  expected['helm_archive_digest']==entries['helm']['digest'],
                  'Kyverno render receipt uses a different Helm')
        target=self.run/'kyverno-render-full.yaml'
        if not target.exists():
            # CRDs exceed the command-output cap; bound the render in owned disk scratch.
            script=("import os,subprocess,sys; p=subprocess.Popen(sys.argv[2:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT); "
                "raw=p.stdout.read(8*1024**2+1); "
                "p.kill() if len(raw)>8*1024**2 else None; code=p.wait(); "
                "assert code==0 and len(raw)<=8*1024**2; "
                "fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600); "
                "assert os.write(fd,raw)==len(raw); os.close(fd); print(len(raw))")
            self.invoke('m25-render',['/usr/bin/python3','-c',script,str(target),self.tools['helm'],
                'template','kyverno',str(self.run/'kyverno.tgz'),'--namespace','kyverno',
                '--include-crds','--skip-tests','--no-hooks',*settings],timeout=30)
        c.require(not target.is_symlink() and target.stat().st_size<=8*1024**2,'Kyverno render bound')
        render=target.read_bytes()
        c.require(hashlib.sha256(render).hexdigest()==expected['render_sha256'],'Kyverno render changed')
        write_private(self.evidence/'m25-render.json',dict(bytes=len(render),sha256=expected['render_sha256'],
                                                        images=expected['images'],chart_digest=entries['kyverno-chart']['digest']))

    def install_kyverno(self):
        entries = {x['name']:x for x in self.lock['dependencies']}
        node = self.data['provision']['node_id']
        for name, repository in [('kyverno-admission','reg.kyverno.io/kyverno/kyverno'),
                                 ('kyverno-init','reg.kyverno.io/kyverno/kyvernopre')]:
            entry = entries[name]
            ref = repository+':v'+entry['version']+'@'+entry['digest']
            base = ('exec',node,'crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock',
                    '--image-endpoint','unix:///run/containerd/containerd.sock')
            self.admit(self.lock);c.require(self.owned_node() is not None,'owned node absent before Kyverno pull')
            self.docker('m23-cri-pull',*base,'pull',ref,timeout=180)
            image = json.loads(self.docker('m23-cri-inspect',*base,'inspecti','-o','json',ref))['status']
            child = c.load_json(c.ROOT/'locks/receipts/m21a'/(name+'-'+entry['platform_digest'].split(':')[1]+'.json'))
            c.require(image['id'] == child['config']['digest'] and
                      any(x.endswith('@'+entry['digest']) or x.endswith('@'+entry['platform_digest'])
                          for x in image['repoDigests']), 'Kyverno CRI identity mismatch')
        settings = ['-f',str(c.ROOT/'composition/kyverno-values.yaml')]
        self.checked_kube('m25-kyverno-namespace','apply','-f','-',stdin=json.dumps(dict(apiVersion='v1',kind='Namespace',metadata=dict(name='kyverno'))).encode())
        self.admit(self.lock);c.require(self.owned_node() is not None,'owned node absent before Kyverno install')
        self.invoke('m25-install',[self.tools['helm'],'upgrade','--install','kyverno',str(self.run/'kyverno.tgz'),
            '--namespace','kyverno','--kubeconfig',self.config['kubeconfig'],'--kube-context',self.config['context'],
            '--no-hooks','--wait=false',*settings],timeout=180)
        self.wait_workload('deployment','kyverno-admission-controller','kyverno',180)
        self.checked_kube('m25-policy-crds','wait','--for=condition=Established','--timeout=90s',
                          'crd/validatingpolicies.policies.kyverno.io',
                          'crd/imagevalidatingpolicies.policies.kyverno.io',timeout=100)
        policies = c.ROOT.parent/'security/policies'
        self.checked_kube('m25-policy-owner','get','namespace','m2-owner-'+self.config['run_id'],'-o','name')
        index=len(self.executor.records)
        response=self.invoke('m25-policies',self.kube_argv('apply','-k',str(policies)),timeout=60,allow_failure=True)
        if self.executor.records[index]['exit_code'] != 0:
            self.admission['failures'].append(dict(operation='m25-policies',response=response.decode('utf-8','replace')[:4000]))
            self.save_admission()
            c.require(False,'Kyverno policy apply failed')
        for kind, name in [('validatingpolicy', PRIV[0]),('validatingpolicy', LATEST[0]),
                           ('imagevalidatingpolicy',SIGNATURE[0])]:
            deadline=time.monotonic()+90
            while not json.loads(self.checked_kube('m25-policy-readiness','get',kind,name,'-o','json')).get('status',{}).get('conditionStatus',{}).get('ready'):
                c.require(time.monotonic()<deadline,'Kyverno policy readiness deadline: '+name)
                time.sleep(1)
        webhooks = json.loads(self.checked_kube('m25-webhook-routing','get','validatingwebhookconfigurations','-o','json'))
        self.admission['webhooks'] = [x for x in webhooks['items'] if 'kyverno' in x['metadata']['name']]
        c.require(self.admission['webhooks'], 'Kyverno validating webhooks missing')
        self.admission['installed_policies'] = {name:json.loads(self.checked_kube('m25-policy-observe','get',kind,name,'-o','json')) for kind,name in
            [('validatingpolicy',PRIV[0]),('validatingpolicy',LATEST[0]),('imagevalidatingpolicy',SIGNATURE[0])]}
        self.save_admission()

    def run_case(self, name):
        if self.admission['cases'][name]['outcome'] == 'PASS':
            return
        self.current_case = name
        row = self.admission['cases'][name]
        row.update(outcome='RUNNING', started_at=utc())
        self.save_admission()
        print('M2.5 case: '+name,flush=True)
        generic = self.pod('m25-'+name.lower())
        image = generic['spec']['containers'][0]['image']
        if name == 'ADM-01':
            self.ensure_fixture(self.pod('m25-base'))
            self.wait_pod('m25-base')
        elif name in {'ADM-02','ADM-03'}:
            item = dict(generic['spec']['containers'][0]);item['securityContext']['privileged'] = True;item['securityContext']['allowPrivilegeEscalation']=True
            if name == 'ADM-02': generic['spec']['containers'] = [item]
            else: item['name']='init';generic['spec']['initContainers']=[item]
            self.dry(generic,PRIV)
        elif name == 'ADM-04':
            self.ephemeral('m25-base',image,privileged=True,suffix='privileged',policy=PRIV)
        elif name in {'ADM-05','ADM-06'}:
            for ref in (['busybox:latest'] if name == 'ADM-05' else ['busybox','registry.example.com:5000/app']):
                generic['spec']['containers'][0]['image'] = ref;self.dry(generic,LATEST)
        elif name == 'ADM-07':
            for ref in ['busybox:1.37',image]:
                generic['spec']['containers'][0]['image']=ref;self.dry(generic)
        elif name == 'ADM-08':
            for ref in ['busybox:latest','busybox']:
                generic['spec']['initContainers']=[dict(name='init',image=ref)];self.dry(generic,LATEST)
        elif name == 'ADM-09':
            for suffix,ref in [('latest','busybox:latest'),('implicit','busybox')]:
                self.ephemeral('m25-base',ref,suffix=suffix,policy=LATEST)
            self.ephemeral('m25-base',image,suffix='pinned',persist=True)
        elif name == 'ADM-10':
            obj=self.get_pod('m25-base');obj['metadata'].setdefault('annotations',{})['m25-update']='allowed'
            self.request('replace','-f','-',obj=obj)
            c.require(self.get_pod('m25-base')['metadata']['annotations']['m25-update']=='allowed','update not persisted')
            self.request('delete','pod','m25-base','-n',self.namespace,'--wait=false')
            deadline=time.monotonic()+60
            while self.checked_kube('m25-deletion-absence','-n',self.namespace,'get','pod','m25-base',
                                    '--ignore-not-found','-o','name').strip():
                c.require(time.monotonic()<deadline,'legitimate Pod deletion deadline')
                time.sleep(1)
        elif name == 'ADM-11':
            for ns in ['kube-system','kube-public','kube-node-lease']:
                generic['metadata']['namespace']=ns
                generic['spec']['containers'][0].update(image='busybox:latest',securityContext=dict(privileged=True))
                self.dry(generic)
        elif name == 'SIG-01':
            obj=self.pod('m25-signed',self.signed,'aegis-api',True)
            self.ensure_fixture(obj);self.wait_pod('m25-signed','aegis-api')
        elif name in {'SIG-02','SIG-03','SIG-04','SIG-07'}:
            ref,reason={'SIG-02':(self.unsigned,'no signatures found'),
                        'SIG-03':(self.wrong,'none of the expected identities matched'),
                        'SIG-04':(self.child,'no signatures found'),
                        'SIG-07':(self.sibling,'no signatures found')}[name]
            self.dry(self.pod('m25-'+name.lower(),ref,'aegis-api',True),SIGNATURE,reason)
        elif name == 'SIG-05':
            self.dry(self.pod('m25-wrong-ns',self.unsigned,self.namespace,True))
            for label in [None,'other']:
                obj=self.pod('m25-label',self.unsigned,'aegis-api',True)
                obj['metadata']['labels']={} if label is None else {'app':label}
                self.dry(obj)
        elif name == 'SIG-06':
            self.dry(self.pod('m25-other-image',image,'aegis-api',True))
        elif name == 'SIG-08':
            for ref,policy,reason in [(self.signed,None,None),(self.unsigned,SIGNATURE,'no signatures found')]:
                obj=self.pod('m25-init',self.signed,'aegis-api',True)
                obj['spec']['initContainers']=[dict(name='init',image=ref,command=['/aegis-api'])]
                self.dry(obj,policy,reason)
                self.ephemeral('m25-signed',ref,signed=True,suffix='signature',policy=policy,reason=reason)
        elif name == 'SIG-09':
            template=self.pod('m25-deployment',self.signed,'aegis-api',True)
            template['spec']['restartPolicy']='Always'
            obj=dict(apiVersion='apps/v1',kind='Deployment',metadata=dict(name='m25-deployment',namespace='aegis-api'),
                     spec=dict(replicas=1,selector=dict(matchLabels=dict(app='aegis-api',test='m25')),
                               template=dict(metadata=dict(labels=dict(app='aegis-api',test='m25')),spec=template['spec'])))
            self.ensure_fixture(obj)
            self.wait_workload('deployment','m25-deployment','aegis-api',120)
            pods=json.loads(self.checked_kube('m25-generated-pod','-n','aegis-api','get','pods','-l','test=m25','-o','json'))['items']
            c.require(len(pods)==1 and pods[0]['status']['phase']=='Running' and
                      all(x['ready'] for x in pods[0]['status']['containerStatuses']), 'generated signed Pod not ready')
            owner=next(x for x in pods[0]['metadata']['ownerReferences'] if x.get('controller'))
            rs=self.get('replicaset',owner['name'],'aegis-api')
            deployment=self.get('deployment','m25-deployment','aegis-api')
            c.require(owner['kind']=='ReplicaSet' and owner['uid']==rs['metadata']['uid'] and
                      any(x.get('controller') and x['kind']=='Deployment' and x['uid']==deployment['metadata']['uid']
                          for x in rs['metadata']['ownerReferences']),'generated Pod ownership chain mismatch')
            row['observations'].append(dict(generated_pod_uid=pods[0]['metadata']['uid'],
                replicaset_uid=rs['metadata']['uid'],deployment_uid=deployment['metadata']['uid'],
                image=pods[0]['spec']['containers'][0]['image']))
            obj['metadata']['name']='m25-unsigned-deployment';obj['spec']['template']['spec']['containers'][0]['image']=self.unsigned
            self.dry(obj,SIGNATURE,'no signatures found')
            obj=self.get('deployment','m25-deployment','aegis-api')
            obj['spec']['template']['spec']['containers'][0]['image']=self.unsigned
            self.dry(obj,SIGNATURE,'no signatures found',update=True)
            obj=self.get('deployment','m25-deployment','aegis-api')
            obj['spec']['template']['metadata'].setdefault('annotations',{})['m25-update']='signed'
            self.request('replace','-f','-',obj=obj)
            self.wait_workload('deployment','m25-deployment','aegis-api',120)
        row.update(outcome='PASS',finished_at=utc());self.save_admission();self.current_case=None

    def scenario(self):
        self.lock = c.load_json(c.ROOT/'locks/dependencies-v1.json')
        fixtures = c.load_json(c.ROOT/'locks/receipts/m25/prerequisites.json')
        refs={x['name']:x['repository']+'@'+x['digest'] for x in fixtures['fixtures']}
        self.signed,self.unsigned,self.wrong,self.child=[refs[x] for x in
            ['current-release','unsigned-child','wrong-signer','historical-child']]
        sibling=c.load_json(c.ROOT/'locks/receipts/m25/sig07-verification.json')
        self.sibling=sibling['repository']+'@'+sibling['digest']
        self.namespace='m2-owner-'+self.config['run_id']
        if 'network-ready' not in self.admission['checkpoints']:
            self.wait_workload('deployment','cilium-operator','kube-system',180)
            self.wait_workload('deployment','coredns','kube-system',180)
            namespace=(c.ROOT.parent/'apps/aegis-api/namespace.yaml').read_bytes()
            c.require(len(namespace)<=8192 and b'kind: Namespace' in namespace,'invalid API namespace fixture')
            self.checked_kube('m25-namespace','apply','-f','-',stdin=namespace)
            self.admission['checkpoints'].append('network-ready');self.save_admission()
        if 'kyverno-ready' not in self.admission['checkpoints']:
            self.install_kyverno();self.admission['checkpoints'].append('kyverno-ready');self.save_admission()
        for case in ('ADM-01','ADM-02','SIG-01','SIG-02'):self.run_case(case)
        for case in CASES:self.run_case(case)
        if 'flux-baseline' not in self.admission['checkpoints']:
            self.request('delete','pod','m25-signed','-n','aegis-api','--ignore-not-found','--wait=false')
            self.request('delete','deployment','m25-deployment','-n','aegis-api','--ignore-not-found','--wait=false')
            deadline=time.monotonic()+90
            while self.checked_kube('m25-test-pod-absence','-n','aegis-api','get','pods','-l','test=m25',
                                    '-o','name').strip():
                c.require(time.monotonic()<deadline,'M2.5 fixture cleanup deadline')
                time.sleep(1)
            super().scenario();self.admission['checkpoints'].append('flux-baseline');self.save_admission()
        if 'regressions' not in self.admission['checkpoints']:
            # Periodic Flux reconciliation after policy installation; no forced reconcile.
            before=time.monotonic()
            self.checked_kube('m25-drift','-n','aegis-api','annotate','deployment','aegis-api',
                              'aegis.integration/desired=diverged','--overwrite')
            while self.get('deployment','aegis-api','aegis-api')['metadata']['annotations'].get('aegis.integration/desired')!='stable':
                c.require(time.monotonic()-before<90,'post-policy Flux recovery deadline');time.sleep(1)
            self.admission['post_policy_flux_recovery_ms']=int((time.monotonic()-before)*1000)
            self.connectivity(80)
            self.admission['checkpoints'].append('regressions');self.save_admission()
        self.admission['scenario_complete']=True;self.save_admission()

    def in_testing(self):
        if self.phase == 'formal':
            return self.scenario()
        while True:
            command_start=len(self.executor.records)
            try:
                return self.scenario()
            except (CommandFailure,c.Invalid,KeyError,ValueError,TypeError) as exc:
                failure=dict(observed_at=utc(),case=self.current_case,error=type(exc).__name__,message=str(exc)[:200])
                self.admission['failures'].append(failure)
                if self.current_case:self.admission['cases'][self.current_case]['outcome']='FAIL'
                self.save_admission();print('M2.5 DEVELOPMENT FAILED '+json.dumps(failure),flush=True)
                # Identity/resource violations are fatal; ordinary scenario defects retain the owned cluster.
                self.admit(self.lock)
                self.binding();c.require(self.owned_node() is not None,'owned node absent')
                self.checked_kube('m25-recovery-owner','get','namespace',self.namespace,'-o','name')
                print('Owned cluster retained; enter retry or cleanup.',flush=True)
                while time.monotonic()-self.origin < 1500-180:
                    if self.tick:self.tick()
                    if select.select([sys.stdin],[],[],5)[0]:
                        command=sys.stdin.readline().strip()
                        if command=='cleanup':raise
                        if command=='retry':
                            c.require(c.fingerprint(c.load_json(c.ROOT/'locks/dependencies-v1.json'))==self.config['lock_sha256'],
                                      'dependency lock changed during development')
                            failure['commands']=[r for r in self.executor.records[command_start:]
                                if r['exit_code']!=0 or any(r[k] for k in ('timed_out','truncated','interrupted'))]
                            self.save_admission()
                            self.executor.records[command_start:]=[r for r in self.executor.records[command_start:]
                                if r['exit_code']==0 and not any(r[k] for k in ('timed_out','truncated','interrupted'))]
                            break
                else:raise


class AdmissionLifecycle(l.Lifecycle):
    def finish(self):
        if self.b.phase == 'development':
            self.b.admission['development_start_candidate']=self.candidate
            self.candidate=l.candidate_fingerprint()
        try:
            base=super().finish()
        except c.Invalid as error:
            # Fail closed while preserving the bounded raw observations and verified cleanup.
            result=dict(profile='M2.5',phase=self.b.phase,run_id=self.b.config['run_id'],outcome='FAIL',
                cases={k:dict(outcome=v['outcome']) for k,v in self.b.admission['cases'].items()},
                cleanup_verified=self.b.data['cleanup']['verified_absent'],
                finalization_error=str(error),observations='m25-observations.json',base_observations='observations.json')
            write_private(self.b.evidence/'m25.json',result)
            return result
        result=dict(self.b.admission,candidate=base['execution']['candidate'],
                    base_run_sha256=hashlib.sha256(read_private(self.b.evidence/'run.json')).hexdigest(),
                    cleanup_verified=base['cleanup']['verified_absent'],
                    outcome='PASS' if base['outcome']=='PASS' and self.b.admission.get('scenario_complete') and
                    all(x['outcome']=='PASS' for x in self.b.admission['cases'].values()) else 'FAIL')
        if self.b.phase == 'formal' and result['outcome']=='PASS':
            try:
                m24.validate_scenarios(self.b.flux,base['execution']['commands'])
                c.require({'network-ready','kyverno-ready','flux-baseline','regressions'} <= set(self.b.admission['checkpoints']),
                          'M2.5 formal checkpoints incomplete')
                c.require(all(case['observations'] and all(
                    classify_response(row['exit_code'],row['response'],row.get('expected_policy'),row.get('expected_reason'))
                    for row in case['observations'] if 'passed' in row)
                    for case in self.b.admission['cases'].values()),'M2.5 formal admission attribution invalid')
                result['command_receipts_validated']=True
            except c.Invalid as error:
                result.update(outcome='FAIL',command_receipts_validated=False,validation_error=str(error))
        write_private(self.b.evidence/'m25.json',result)
        return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True);parser.add_argument('--root',required=True)
    parser.add_argument('--record',required=True);parser.add_argument('--chart',required=True)
    parser.add_argument('--authorize-runtime',action='store_true')
    parser.add_argument('--phase',choices=('development','formal'),default='development')
    parser.add_argument('--cleanup',action='store_true')
    args=parser.parse_args();c.require(args.authorize_runtime,'explicit development authorization required')
    config=json.loads(read_private(args.config));record=Path(args.record)
    common=Path(subprocess.check_output(['git','rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip())
    c.require(record==common/('m2-5-formal' if args.phase=='formal' else 'm2-5-development')/config['run_id']/'private.json','M2.5 journal path mismatch')
    with l.exclusive(args.root):
        backend=AdmissionBackend(config,args.root,record,phase=args.phase);backend.chart_source=args.chart
        if args.cleanup:
            return 0 if l.recover(backend)['verified_absent'] else 3
        result=AdmissionLifecycle(backend,c.load_json(c.ROOT/'locks/dependencies-v1.json')).execute()
        print(json.dumps(dict(outcome=result['outcome'],cleanup_verified=result['cleanup_verified'])),flush=True)
        return 0 if result['outcome']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
