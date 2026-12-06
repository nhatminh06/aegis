"""Owned M2.6 Cilium ingress experiment on the qualified M2.5 runtime."""
import argparse
from datetime import datetime
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

from integration.harness import contracts as c, lifecycle as l, m25
from integration.harness.runtime import read_private, utc, write_private

CASES = [f'NET-{n:02}' for n in range(1, 7)]
POLICY = c.ROOT.parent/'apps/aegis-api/networkpolicy.yaml'


def denied_response(code, text):
    return code != 0 and 'download timed out' in text.lower() and not any(
        word in text.lower() for word in ('refused','not found','bad address','no such host'))


def validate_network(result, commands):
    c.require(all(result['cases'][name]=='PASS' for name in CASES),'NET matrix incomplete')
    x=result['observations']
    c.require(x['policy_sha256']==hashlib.sha256(POLICY.read_bytes()).hexdigest() and
              x['policy']['sha256']==x['policy_sha256'] and x['policy']['generation']>=1,
              'candidate policy identity mismatch')
    c.require(x['unrestricted_endpoint']['ingress_enforcement']=='none' and
              x['removed_endpoint']['ingress_enforcement']=='none' and
              x['realized_endpoint']['ingress_enforcement']=='ingress' and
              x['realized_endpoint']['policy_uid']==x['policy']['uid'] and
              x['reapplied_endpoint']['ingress_enforcement']=='ingress',
              'Cilium policy realization incomplete')
    c.require(0<=x['policy_realization_ms']<=60000 and
              0<=x['connectivity_restoration_ms']<=60000 and
              0<=x['isolation_restoration_ms']<=60000,'network transition deadline')
    clients={name:ns for name,ns,_ in x['clients']}
    c.require(len(clients)==4 and set(clients)=={
        'm26-allowed','m26-wrong-label','m26-wrong-namespace','m26-wrong-both'},
        'network client matrix incomplete')
    routes={(x['service_ip'],80),(x['pod_ip'],8080)}
    def triplet(rows,name,allowed):
        c.require(len(rows)==6 and all(row['client']==name and row['namespace']==clients[name] and
                  row['allowed'] is allowed for row in rows),'network probe matrix incomplete')
        for route in routes:
            selected=[row for row in rows if (row['address'],row['port'])==route]
            c.require(len(selected)==3 and all(
                row['exit_code']==0 and row['response'].strip()=='{"status":"ok"}' if allowed
                else denied_response(row['exit_code'],row['response']) for row in selected),
                'network route oracle failed')
    for name in clients:triplet(x['baseline'][name],name,True)
    triplet(x['authorized'],'m26-allowed',True)
    for name in clients.keys()-{'m26-allowed'}:
        triplet(x['denied'][name],name,False)
        triplet(x['restored'][name],name,True)
        triplet(x['reapplied_denied'][name],name,False)
        c.require(x['drops'][name] and all(row['reason']=='POLICY_DENIED' and
                  row['destination_ip']==x['pod_ip'] and row['port']==8080 and
                  row['source_identity']>0 and row['destination_identity']==x['realized_endpoint']['identity'] and
                  datetime.fromisoformat(row['time'].replace('Z','+00:00')) >=
                  datetime.fromisoformat(x['denied_started_at'][name].replace('Z','+00:00'))
                  for row in x['drops'][name]),'Cilium drop tuple missing')
    triplet(x['reapplied_authorized'],'m26-allowed',True)
    negative=x['negative_controls']
    c.require({'missing-client','missing-backend','missing-command','dns','refusal',
               'additive_allow','isolation_after_additive_removal','drop_after_additive_removal'} <= negative.keys(),
              'negative controls incomplete')
    for name in ('missing-client','missing-backend','missing-command','dns','refusal'):
        row=negative[name]
        c.require(row['exit_code']!=0 and not denied_response(row['exit_code'],row['response']),
                  'negative control misclassified')
    c.require(negative['additive_allow']['exit_code']==0 and
              negative['additive_allow']['response'].strip()=='{"status":"ok"}' and
              denied_response(negative['isolation_after_additive_removal']['exit_code'],
                              negative['isolation_after_additive_removal']['response']) and
              negative['drop_after_additive_removal'] and all(
                  datetime.fromisoformat(row['time'].replace('Z','+00:00')) >=
                  datetime.fromisoformat(negative['post_additive_probe_started_at'].replace('Z','+00:00'))
                  for row in negative['drop_after_additive_removal']),
              'additive policy control invalid')
    good={row['operation'] for row in commands if row['exit_code']==0 and
          not any(row[key] for key in ('timed_out','truncated','interrupted'))}
    c.require({'m26-http','m26-policy-apply','m26-policy-remove','m26-policy-reapply',
               'm26-cilium-realization','m26-hubble-drops','m26-additive-allow',
               'm26-additive-remove','m26-negative-refusal'} <= good,
              'M2.6 command receipts incomplete')
    return True


class NetworkBackend(m25.AdmissionBackend):
    allow_m26_network_profile = True
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        c.require(self.config.get('m26_network_profile') == 'cilium-ingress-v1',
                  'M2.6 network profile required')
        self.network_test = dict(profile='M2.6', phase=self.phase, run_id=self.config['run_id'],
                                 cases={name:'NOT_RUN' for name in CASES}, observations={})

    def save_network(self):
        write_private(self.evidence/'m26-observations.json', self.network_test)

    def asserted_command(self, operation, mode, argv):
        c.require(mode in {'allowed','denied','negative'},'unknown network assertion')
        script=("import json,subprocess,sys; from integration.harness.m26 import denied_response; "
                "p=subprocess.run(sys.argv[2:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=9); "
                "s=p.stdout.decode('utf-8','replace'); print(json.dumps(dict(exit_code=p.returncode,response=s))); "
                "ok=(p.returncode==0 and s.strip()=='{\"status\":\"ok\"}') if sys.argv[1]=='allowed' "
                "else denied_response(p.returncode,s) if sys.argv[1]=='denied' "
                "else (p.returncode!=0 and not denied_response(p.returncode,s)); sys.exit(0 if ok else 1)")
        raw=self.invoke(operation,['/usr/bin/python3','-B','-c',script,mode,*argv],timeout=12)
        return json.loads(raw)

    def prior_cleanup(self):
        ledger=self.root/'.m2-6-attempts.json'
        if not ledger.exists():return
        for row in json.loads(read_private(ledger)):
            if row['run_id']==self.config['run_id']:continue
            prior=Path(row['evidence'])
            journal=json.loads(read_private(prior/'private.json'))
            absent=json.loads(read_private(prior/'independent-absence.json'))
            c.require(journal['state']=='CLEANED' and journal['cleanup']['verified_absent'] and
                      absent['verified_absent'], 'prior M2.6 cleanup unverified')

    def reserve_creation(self):
        auth=json.loads(read_private(self.evidence.parent/'authorization.json'))
        if self.config.get('hosted_runtime'):
            c.require(auth==dict(purpose='M2.8 hosted runtime qualification',max_clusters=5,
                                 lifetime_seconds=2100) and
                      os.environ.get('GITHUB_ACTIONS')=='true' and
                      os.environ.get('GITHUB_EVENT_NAME')=='workflow_dispatch' and
                      os.environ.get('GITHUB_REF')=='refs/heads/main' and
                      os.environ.get('GITHUB_SHA')==self.config['candidate_commit'],
                      'M2.8 trusted hosted authorization mismatch')
        else:
            c.require(auth==dict(purpose='M2.6 disposable network qualification',max_clusters=4,
                                 lifetime_seconds=2100), 'M2.6 authorization mismatch')
        if self.phase=='formal':
            if self.config.get('hosted_runtime'):
                gate=json.loads(read_private(self.evidence.parent/'hosted-gate.json'))
                c.require(gate==dict(authority='reviewed-main-workflow_dispatch',
                                     run_id=self.config['run_id'],
                                     github_run_id=self.config['hosted_run_id'],
                                     github_attempt=self.config['hosted_attempt'],
                                     candidate=l.candidate_fingerprint()) and
                          not gate['candidate']['uncommitted'],
                          'M2.8 trusted-main candidate gate mismatch')
            else:
                gate=json.loads(read_private(self.evidence.parent/'qualified.json'))
                c.require(gate['static_pass'] is True and gate['independent_review_pass'] is True and
                          gate['candidate']==l.candidate_fingerprint() and
                          not gate['candidate']['uncommitted'], 'M2.6 frozen formal candidate mismatch')
        ledger=self.root/'.m2-6-attempts.json'
        attempts=json.loads(read_private(ledger)) if ledger.exists() else []
        c.require(type(attempts) is list and len(attempts)<(5 if self.config.get('hosted_runtime') else 4),
                  'M2.6 cluster allowance exhausted')
        self.prior_cleanup()
        attempts.append(dict(run_id=self.config['run_id'],phase=self.phase,evidence=str(self.evidence),
                             candidate=l.candidate_fingerprint(),started_at=utc()))
        write_private(ledger,attempts)

    def client_pod(self, name, namespace, label, image):
        labels={l.OWNER:self.config['run_id']}
        if label:labels['app.kubernetes.io/name']=label
        return dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace=namespace,labels=labels),
                    spec=dict(restartPolicy='Always',automountServiceAccountToken=False,
                              securityContext=dict(runAsNonRoot=True,runAsUser=65534,
                                                   seccompProfile=dict(type='RuntimeDefault')),
                              containers=[dict(name='probe',image=image,imagePullPolicy='IfNotPresent',
                                               command=['sh','-c','sleep 1200'],
                                               resources=dict(requests=dict(cpu='10m',memory='16Mi'),
                                                              limits=dict(cpu='100m',memory='64Mi')),
                                               securityContext=dict(allowPrivilegeEscalation=False,
                                                                    readOnlyRootFilesystem=True,
                                                                    capabilities=dict(drop=['ALL']))) ]))

    def endpoints(self):
        pods=json.loads(self.checked_kube('m26-backend-pods','-n','aegis-api','get','pods',
                                          '-l','app=aegis-api','-o','json'))['items']
        ready=[p for p in pods if p['status'].get('phase')=='Running' and
               all(x.get('ready') for x in p['status'].get('containerStatuses',[]))]
        c.require(len(ready)==1 and ready[0]['status'].get('podIP'), 'backend not uniquely Ready')
        pod=ready[0]
        service=self.get('service','aegis-api','aegis-api')
        c.require(service['spec']['ports'][0]['port']==80,'backend Service port changed')
        slices=json.loads(self.checked_kube('m26-endpoints','-n','aegis-api','get','endpointslices',
                                            '-l','kubernetes.io/service-name=aegis-api','-o','json'))['items']
        c.require(any(pod['status']['podIP'] in e.get('addresses',[]) and
                      e.get('conditions',{}).get('ready') is True
                      for item in slices for e in item.get('endpoints',[])), 'EndpointSlice backend mismatch')
        return service['spec']['clusterIP'],pod['status']['podIP'],pod['metadata']['name']

    def agent(self):
        pods=json.loads(self.checked_kube('m26-cilium-agent','-n','kube-system','get','pods',
                                          '-l','k8s-app=cilium','-o','json'))['items']
        c.require(len(pods)==1 and pods[0]['status']['phase']=='Running', 'Cilium agent unavailable')
        return pods[0]['metadata']['name']

    def policy_inventory(self, expected):
        ordinary=json.loads(self.checked_kube('m26-policy-inventory','-n','aegis-api',
            'get','networkpolicies','-o','json'))['items']
        cilium=json.loads(self.checked_kube('m26-cilium-policy-inventory','-n','aegis-api',
            'get','ciliumnetworkpolicies','-o','json'))['items']
        clusterwide=json.loads(self.checked_kube('m26-cluster-policy-inventory',
            'get','ciliumclusterwidenetworkpolicies','-o','json'))['items']
        c.require({x['metadata']['name'] for x in ordinary}==expected and not cilium and
                  not clusterwide,'unrelated additive allow policy present')

    def realization(self, backend, pod_ip, policy=None, excluded_uid=None):
        deadline=time.monotonic()+60
        agent=self.agent()
        while True:
            endpoints=json.loads(self.checked_kube('m26-cilium-endpoints','-n','aegis-api',
                'get','ciliumendpoints','-o','json'))['items']
            match=[e for e in endpoints if e['metadata']['name']==backend and
                   any(x.get('ipv4')==pod_ip for x in e.get('status',{}).get('networking',{}).get('addressing',[]))]
            c.require(len(match)==1 and type(match[0]['status'].get('id')) is int and
                      type(match[0]['status'].get('identity',{}).get('id')) is int,
                      'backend Cilium endpoint identity missing')
            endpoint_id=match[0]['status']['id']
            detail=json.loads(self.checked_kube('m26-cilium-realization','-n','kube-system',
                'exec',agent,'--','cilium-dbg','endpoint','get',str(endpoint_id),'-o','json'))
            c.require(len(detail)==1 and detail[0]['id']==endpoint_id,'Cilium endpoint changed')
            realized=detail[0]['status']['policy']['realized']
            ingress=realized.get('l4',{}).get('ingress',[])
            rules=[tag for entry in ingress for group in entry.get('derived-from-rules',[]) for tag in group]
            enabled=realized.get('policy-enabled')
            present=(policy is not None and enabled=='ingress' and any(
                'k8s:io.cilium.k8s.policy.uid='+policy['uid']==tag for tag in rules) and
                (excluded_uid is None or not any(
                    'k8s:io.cilium.k8s.policy.uid='+excluded_uid==tag for tag in rules)))
            absent=policy is None and enabled=='none' and not any('aegis-api-ingress' in tag for tag in rules)
            if present or absent:
                return dict(endpoint_id=endpoint_id,identity=match[0]['status']['identity']['id'],
                            policy_revision=realized['policy-revision'],ingress_enforcement=enabled,
                            policy_uid=policy['uid'] if policy else None,observed_at=utc())
            c.require(time.monotonic()<deadline,'Cilium policy realization deadline')
            time.sleep(1)

    def drops(self, client, namespace, backend, pod_ip, since):
        agent=self.agent()
        pod=self.get('pod',client,namespace)
        raw=self.checked_kube('m26-hubble-drops','-n','kube-system','exec',agent,'--',
            'hubble','observe','--from-pod',namespace+'/'+client,'--to-pod','aegis-api/'+backend,
            '--to-port','8080','--verdict','DROPPED','--last','20','-o','json')
        rows=[]
        for line in raw.splitlines():
            flow=json.loads(line)['flow']
            if (flow.get('verdict')=='DROPPED' and flow.get('drop_reason_desc')=='POLICY_DENIED' and
                flow.get('IP',{}).get('source')==pod['status']['podIP'] and
                flow.get('IP',{}).get('destination')==pod_ip and
                flow.get('l4',{}).get('TCP',{}).get('destination_port')==8080 and
                flow.get('source',{}).get('pod_name')==client and
                flow.get('destination',{}).get('pod_name')==backend):
                if datetime.fromisoformat(flow['time'].replace('Z','+00:00')) < datetime.fromisoformat(
                    since.replace('Z','+00:00')):continue
                rows.append(dict(time=flow['time'],source_ip=flow['IP']['source'],
                                 destination_ip=pod_ip,port=8080,reason='POLICY_DENIED',
                                 source_identity=flow['source']['identity'],
                                 destination_identity=flow['destination']['identity']))
        c.require(rows,'Cilium policy drop for expected tuple missing')
        return rows[:3]

    def request_route(self, client, namespace, address, port, allowed):
        url='http://'+address+':'+str(port)+'/healthz'
        argv=self.kube_argv('-n',namespace,'exec',client,'--','sh','-c',
                            'timeout 5 wget -T 2 -qO- '+url)
        result=self.asserted_command('m26-http','allowed' if allowed else 'denied',argv)
        text=result['response']
        return dict(client=client,namespace=namespace,address=address,port=port,
                    exit_code=result['exit_code'],response=text[:250],allowed=allowed,
                    observed_at=utc())

    def triplet(self, client, namespace, routes, allowed):
        return [self.request_route(client,namespace,address,port,allowed)
                for address,port in routes for _ in range(3)]

    def negative_controls(self, owner, service_ip, pod_ip, backend):
        self.checked_kube('m26-negative-owner','get','namespace',owner,'-o','name')
        probes=[('missing-client',self.kube_argv('-n',owner,'exec','m26-missing','--','sh','-c','true')),
                ('missing-backend',self.kube_argv('-n','aegis-api','get','pod','m26-missing','-o','name')),
                ('missing-command',self.kube_argv('-n','observability','exec','m26-allowed','--','m26-no-command')),
                ('dns',self.kube_argv('-n','observability','exec','m26-allowed','--','nslookup','m26.invalid')),
                ('refusal',self.kube_argv('-n','observability','exec','m26-allowed','--','sh','-c',
                                         'timeout 5 wget -T 2 -qO- http://127.0.0.1:9/healthz'))]
        results={}
        for name,argv in probes:
            result=self.asserted_command('m26-negative-'+name,'negative',argv)
            results[name]=dict(exit_code=result['exit_code'],response=result['response'][:250])
        # An additive allow must make isolation fail; remove it before finishing.
        additive=dict(apiVersion='networking.k8s.io/v1',kind='NetworkPolicy',
            metadata=dict(name='m26-permissive-control',namespace='aegis-api',
                          labels={l.OWNER:self.config['run_id']}),
            spec=dict(podSelector=dict(matchLabels=dict(app='aegis-api')),
                      policyTypes=['Ingress'],ingress=[dict(
                          **{'from':[dict(namespaceSelector=dict(matchLabels={
                              'kubernetes.io/metadata.name':'observability'}))]},
                          ports=[dict(protocol='TCP',port=8080)])]))
        self.checked_kube('m26-additive-allow','apply','-f','-',stdin=json.dumps(additive).encode())
        try:
            additive_uid=self.get('networkpolicy','m26-permissive-control','aegis-api')['metadata']['uid']
            results['additive_endpoint']=self.realization(backend,pod_ip,dict(uid=additive_uid))
            allowed=self.request_route('m26-wrong-label','observability',pod_ip,8080,True)
            c.require(not denied_response(allowed['exit_code'],allowed['response']),
                      'additive allow falsely classified as isolation')
            results['additive_allow']=allowed
        finally:
            self.checked_kube('m26-additive-remove','-n','aegis-api','delete','networkpolicy',
                              'm26-permissive-control','--wait=true')
        intended_uid=self.get('networkpolicy','aegis-api-ingress','aegis-api')['metadata']['uid']
        results['after_additive_endpoint']=self.realization(
            backend,pod_ip,dict(uid=intended_uid),excluded_uid=additive_uid)
        results['post_additive_probe_started_at']=utc()
        results['isolation_after_additive_removal']=self.request_route(
            'm26-wrong-label','observability',pod_ip,8080,False)
        results['drop_after_additive_removal']=self.drops('m26-wrong-label','observability',backend,pod_ip,
                                                          results['post_additive_probe_started_at'])
        self.triplet('m26-allowed','observability',[(service_ip,80),(pod_ip,8080)],True)
        return results

    def scenario(self):
        super().scenario()
        self.network_scenario()

    def network_scenario(self):
        if self.network_test['cases']['NET-06']=='PASS':return
        c.require(POLICY.read_bytes().count(b'kind: NetworkPolicy')==1,'policy identity changed')
        policy_sha=hashlib.sha256(POLICY.read_bytes()).hexdigest()
        lock=c.load_json(c.ROOT/'locks/dependencies-v1.json')
        image=m25.m23.pinned_image(next(x for x in lock['dependencies'] if x['name']=='network-probe'))
        owner='m2-owner-'+self.config['run_id']
        self.checked_kube('m26-observability','apply','-f','-',stdin=json.dumps(dict(
            apiVersion='v1',kind='Namespace',metadata=dict(name='observability',
            labels={l.OWNER:self.config['run_id']}))).encode())
        clients=[('m26-allowed','observability','prometheus'),
                 ('m26-wrong-label','observability','other'),
                 ('m26-wrong-namespace',owner,'prometheus'),
                 ('m26-wrong-both',owner,'other')]
        for name,ns,label in clients:
            self.checked_kube('m26-client-create','apply','-f','-',
                              stdin=json.dumps(self.client_pod(name,ns,label,image)).encode())
            self.checked_kube('m26-client-ready','-n',ns,'wait','--for=condition=Ready',
                              'pod/'+name,'--timeout=120s',timeout=130)
            self.checked_kube('m26-client-dns','-n',ns,'exec',name,'--','nslookup',
                              'aegis-api.aegis-api.svc.cluster.local')
        service_ip,pod_ip,backend=self.endpoints()
        routes=[(service_ip,80),(pod_ip,8080)]
        self.policy_inventory(set())
        self.network_test['observations'].update(policy_sha256=policy_sha,
                                                  service_ip=service_ip,pod_ip=pod_ip,backend=backend,
                                                  clients=clients)
        self.network_test['observations']['unrestricted_endpoint']=self.realization(backend,pod_ip)
        self.network_test['observations']['baseline']={name:self.triplet(name,ns,routes,True)
                                                        for name,ns,_ in clients}
        self.network_test['cases']['NET-01']='PASS';self.save_network()
        started=time.monotonic()
        self.checked_kube('m26-policy-apply','apply','-f',str(POLICY))
        policy=self.get('networkpolicy','aegis-api-ingress','aegis-api')
        c.require(policy['metadata']['generation']>=1 and
                  policy['spec']['podSelector']['matchLabels']=={'app':'aegis-api'},
                  'network policy identity mismatch')
        self.network_test['observations']['policy']=dict(uid=policy['metadata']['uid'],
            generation=policy['metadata']['generation'],sha256=policy_sha)
        self.policy_inventory({'aegis-api-ingress'})
        self.network_test['observations']['realized_endpoint']=self.realization(
            backend,pod_ip,self.network_test['observations']['policy'])
        self.network_test['observations']['policy_realization_ms']=int((time.monotonic()-started)*1000)
        self.network_test['cases']['NET-02']='PASS';self.save_network()
        self.network_test['observations']['authorized']=self.triplet('m26-allowed','observability',routes,True)
        self.network_test['cases']['NET-03']='PASS';self.save_network()
        denied={};drops={};started_at={}
        for name,ns,_ in clients[1:]:
            started_at[name]=utc()
            denied[name]=self.triplet(name,ns,routes,False)
            self.triplet('m26-allowed','observability',routes,True)
            drops[name]=self.drops(name,ns,backend,pod_ip,started_at[name])
        self.network_test['observations']['denied']=denied
        self.network_test['observations']['denied_started_at']=started_at
        self.network_test['observations']['drops']=drops
        self.network_test['cases']['NET-04']='PASS';self.save_network()
        started=time.monotonic()
        self.checked_kube('m26-policy-remove','delete','-f',str(POLICY),'--wait=true')
        self.network_test['observations']['removed_endpoint']=self.realization(backend,pod_ip)
        restored={name:self.triplet(name,ns,routes,True) for name,ns,_ in clients[1:]}
        restoration_ms=int((time.monotonic()-started)*1000)
        started=time.monotonic()
        self.checked_kube('m26-policy-reapply','apply','-f',str(POLICY))
        c.require(hashlib.sha256(POLICY.read_bytes()).hexdigest()==policy_sha,'restored policy bytes changed')
        self.policy_inventory({'aegis-api-ingress'})
        restored_policy=self.get('networkpolicy','aegis-api-ingress','aegis-api')
        self.network_test['observations']['reapplied_endpoint']=self.realization(
            backend,pod_ip,dict(uid=restored_policy['metadata']['uid']))
        reapplied_authorized=self.triplet('m26-allowed','observability',routes,True)
        reapplied_denied={name:self.triplet(name,ns,routes,False) for name,ns,_ in clients[1:]}
        self.network_test['observations'].update(restored=restored,
            reapplied_authorized=reapplied_authorized,reapplied_denied=reapplied_denied,
            connectivity_restoration_ms=restoration_ms,
            isolation_restoration_ms=int((time.monotonic()-started)*1000))
        self.network_test['cases']['NET-05']='PASS';self.save_network()
        self.network_test['observations']['negative_controls']=self.negative_controls(
            owner,service_ip,pod_ip,backend)
        self.network_test['cases']['NET-06']='PASS';self.save_network()


class NetworkLifecycle(m25.AdmissionLifecycle):
    def finish(self):
        result=super().finish()
        passed=result['outcome']=='PASS' and all(x=='PASS' for x in self.b.network_test['cases'].values())
        validation_error=None
        if passed and self.b.phase=='formal':
            try:
                base=json.loads(read_private(self.b.evidence/'run.json'))
                validate_network(self.b.network_test,base['execution']['commands'])
            except (c.Invalid,KeyError,ValueError) as exc:
                passed=False;validation_error=str(exc)
        output=dict(profile='M2.6',phase=self.b.phase,run_id=self.b.config['run_id'],
                    outcome='PASS' if passed else 'FAIL',cases=self.b.network_test['cases'],
                    cleanup_verified=result['cleanup_verified'],m25_outcome=result['outcome'],
                    command_receipts_validated=passed if self.b.phase=='formal' else False,
                    validation_error=validation_error,observations='m26-observations.json')
        write_private(self.b.evidence/'m26.json',output)
        return output


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('config','root','record','chart'):parser.add_argument('--'+key,required=True)
    parser.add_argument('--phase',choices=('development','formal'),required=True)
    parser.add_argument('--authorize-runtime',action='store_true')
    parser.add_argument('--cleanup',action='store_true')
    args=parser.parse_args();c.require(args.authorize_runtime,'explicit M2.6 authorization required')
    config=json.loads(read_private(args.config));record=Path(args.record)
    common=Path(subprocess.check_output(['git','rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip())
    c.require(record==common/('m2-6-'+args.phase)/config['run_id']/'private.json','M2.6 journal path mismatch')
    with l.exclusive(args.root):
        backend=NetworkBackend(config,args.root,record,phase=args.phase);backend.chart_source=args.chart
        if args.cleanup:return 0 if l.recover(backend)['verified_absent'] else 3
        result=NetworkLifecycle(backend,c.load_json(c.ROOT/'locks/dependencies-v1.json')).execute()
        print(json.dumps(dict(outcome=result['outcome'],cleanup_verified=result['cleanup_verified'])),flush=True)
        return 0 if result['outcome']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
