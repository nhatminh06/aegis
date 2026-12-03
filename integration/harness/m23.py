"""M2.3 disposable Cilium and Aegis API profile on the M2.2 lifecycle."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import time
import urllib.request

from integration.harness import contracts as c
from integration.harness import lifecycle as l
from integration.harness.runtime import read_private, write_private, utc

IMAGES = {
    'cilium-agent': 'quay.io/cilium/cilium',
    'cilium-operator': 'quay.io/cilium/operator-generic',
    'aegis-api': 'ghcr.io/nhatminh06/aegis-api',
    'network-probe': 'docker.io/library/busybox',
}
CAMPAIGN_LEDGER = '.m2-3-campaign-20261203.json'


def pinned_image(entry):
    c.require(entry['name'] in IMAGES and entry['status'] == 'RESOLVED', 'unapproved image')
    return IMAGES[entry['name']] + '@' + entry['digest']


def exact_rendered_images(render, lock):
    c.require(len(render) <= 250_000, 'chart render too large')
    entries = {e['name']:e for e in lock['dependencies']}
    expected = {IMAGES[n]+':v'+entries[n]['version']+'@'+entries[n]['digest']
                for n in ('cilium-agent','cilium-operator')}
    images = set(re.findall(rb'^\s*image:\s*["\']?([^\s"\']+)', render, re.M))
    decoded = {v.decode('ascii') for v in images}
    c.require(decoded == expected, 'Cilium rendered image closure mismatch')
    c.require(b'kind: DaemonSet\n' in render and b'kind: Deployment\n' in render,
              'Cilium workload render missing')
    return sorted(decoded)


def validate_image_archive(path, config_digest):
    """Reject incomplete OCI exports before a cluster creation is reserved."""
    with tarfile.open(path,'r:') as archive:
        listed=archive.getmembers()
        c.require(len(listed)<=1000 and len({m.name for m in listed})==len(listed),
                  'unsafe image archive inventory')
        members={m.name:m for m in listed if m.isfile()}
        c.require('index.json' in members and 'blobs/sha256/'+config_digest.split(':')[1] in members,
                  'single-platform archive missing index or pinned config')
        c.require(all(not m.issym() and not m.islnk() and not Path(m.name).is_absolute() and
                      '..' not in Path(m.name).parts for m in listed),
                  'unsafe image archive member')
        index=json.loads(archive.extractfile('index.json').read())
        platform=[x for x in index['manifests'] if x.get('platform',{}).get('os')=='linux' and
                  x.get('platform',{}).get('architecture')=='amd64']
        c.require(len(platform)==1,'single amd64 image manifest required')
        pending=index['manifests'][:]
        visited=set()
        while pending:
            item=pending.pop();digest=item['digest']
            c.require(re.fullmatch(r'sha256:[0-9a-f]{64}',digest),'invalid image archive digest')
            if digest in visited:continue
            visited.add(digest)
            name='blobs/sha256/'+digest.split(':')[1]
            c.require(name in members,'image archive OCI closure incomplete')
            hasher=hashlib.sha256();blob=b''
            with archive.extractfile(name) as source:
                while chunk:=source.read(1024*1024):
                    hasher.update(chunk)
                    if members[name].size<=2*1024*1024:blob+=chunk
            c.require(hasher.hexdigest()==digest.split(':')[1],
                      'image archive blob checksum mismatch')
            if item.get('mediaType','').endswith(('.image.index.v1+json','.image.manifest.v1+json',
                                                '.manifest.list.v2+json','.manifest.v2+json')):
                c.require(len(blob)==members[name].size,'oversized image archive metadata')
                obj=json.loads(blob)
                pending.extend(obj.get('manifests',[]))
                if 'config' in obj:pending.append(obj['config'])
                pending.extend(obj.get('layers',[]))
        c.require(len(visited)>2 and config_digest in visited,
                  'pinned config outside image archive OCI closure')
    return platform[0]['digest']


def sha256_file(path):
    digest=hashlib.sha256()
    with open(path,'rb') as stream:
        while chunk:=stream.read(1024*1024):digest.update(chunk)
    return digest.hexdigest()


class ApplicationBackend(l.Backend):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.data['application'] = None
        self.data['m23_dependencies'] = []

    def invoke(self, op, argv, timeout=20, stdin=None, allow_failure=False, sampled=True):
        if self.data['state'] not in {'FAILED','BLOCKED','CLEANUP'}:
            remaining=(self.origin+self.config['timeouts']['job_seconds']-
                       self.config['timeouts']['cleanup_seconds']-time.monotonic())
            c.require(remaining>0,'M2.3 job deadline before cleanup')
            timeout=min(timeout,remaining)
        return super().invoke(op,argv,timeout,stdin,allow_failure,sampled)

    def transition(self,state):
        super().transition(state)
        print('M2.3 stage: '+state,file=sys.stderr,flush=True)

    def diagnostics(self):
        result=super().diagnostics()
        if not result.get('available') or not self.data.get('owner_uid'):
            return result
        try:
            self.binding()
            c.require(self.owned_node() is not None,'owned diagnostic node missing')
            identity=self.kubeconfig_identity()
            c.require(identity['context']==self.data['identity']['context'] and
                      identity['ca_sha256']==self.data['identity']['ca_sha256'],
                      'diagnostic cluster identity changed')
            owner=json.loads(self.invoke('m23-diagnostic-owner',self.kube_argv(
                'get','namespace','m2-owner-'+self.config['run_id'],'-o','json'),
                timeout=10,sampled=False))
            c.require(owner['metadata']['uid']==self.data['owner_uid'] and
                      owner['metadata']['labels'].get(l.OWNER)==self.config['run_id'],
                      'diagnostic owner changed')
            out={}
            for kind,name in (('daemonset','cilium'),('deployment','cilium-operator'),
                              ('deployment','coredns')):
                raw=self.invoke('m23-diagnostic-workload',self.kube_argv(
                    '-n','kube-system','get',kind,name,'-o','json'),timeout=10,
                    sampled=False,allow_failure=True)
                if next(x for x in reversed(self.executor.records) if x['operation']=='m23-diagnostic-workload')['exit_code']!=0:
                    continue
                obj=json.loads(raw);status=obj.get('status',{})
                out[kind+'/'+name]={k:status.get(k) for k in (
                    'observedGeneration','desiredNumberScheduled','numberReady',
                    'updatedNumberScheduled','readyReplicas','updatedReplicas')}
            raw=self.invoke('m23-diagnostic-pods',self.kube_argv(
                '-n','kube-system','get','pods','-o','json'),timeout=10,sampled=False,
                allow_failure=True)
            pods=[]
            if next(x for x in reversed(self.executor.records) if x['operation']=='m23-diagnostic-pods')['exit_code']==0:
                for pod in json.loads(raw).get('items',[]):
                    name=pod.get('metadata',{}).get('name','')
                    if not name.startswith(('cilium-','coredns-')):continue
                    status=pod.get('status',{})
                    containers=[]
                    for field in ('initContainerStatuses','containerStatuses'):
                        for item in status.get(field,[]):
                            state=item.get('state',{})
                            waiting=state.get('waiting',{})
                            terminated=state.get('terminated',{})
                            containers.append(dict(name=item.get('name'),ready=item.get('ready'),
                                reason=waiting.get('reason') or terminated.get('reason'),
                                restart_count=item.get('restartCount',0)))
                    pods.append(dict(name=name[:100],phase=status.get('phase'),
                        conditions=[dict(type=x.get('type'),status=x.get('status'),
                            reason=x.get('reason')) for x in status.get('conditions',[])],
                        containers=containers))
            result['m23']=dict(workloads=out,pods=pods[:12])
            def brief(raw):
                lines=raw.decode('utf-8','replace').splitlines()
                selected=[x for x in lines if re.search(r'(?i)error|fail|warn|bpf|cgroup|not found|unready|refused',x)]
                if not selected:selected=lines[-4:]
                return [re.sub(r'/home/[^\s]+','<private-path>',
                        re.sub(r'(?i)(password|token|secret|authorization)[=:][^\s]+',
                               r'\1=<redacted>',x))[:180] for x in selected[-12:]]
            def probe(op,*args):
                raw=self.invoke(op,self.kube_argv(*args),timeout=3,sampled=False,
                                allow_failure=True)
                code=next(x for x in reversed(self.executor.records) if x['operation']==op)['exit_code']
                return dict(exit_code=code,lines=brief(raw))
            result['m23']['api']=probe('m23-diagnostic-api','get','--raw','/readyz')
            events=self.invoke('m23-diagnostic-events',self.kube_argv(
                '-n','kube-system','get','events','-o','json'),timeout=5,sampled=False,
                allow_failure=True)
            if next(x for x in reversed(self.executor.records) if x['operation']=='m23-diagnostic-events')['exit_code']==0:
                result['m23']['events']=[dict(reason=x.get('reason'),message=brief(
                    str(x.get('message','')).encode())[:2]) for x in
                    json.loads(events).get('items',[]) if x.get('type')=='Warning'][-12:]
            result['m23']['details']={}
            ordered=sorted(pods,key=lambda x:0 if x['name'].startswith('cilium-') and
                           not x['name'].startswith('cilium-operator') else
                           1 if x['name'].startswith('cilium-operator') else 2)
            for pod in ordered[:3]:
                name=pod['name']
                result['m23']['details'][name]=dict(
                    description=probe('m23-diagnostic-describe','-n','kube-system',
                                      'describe','pod',name),logs={})
                selected=([x for x in pod['containers'] if x['name'] in {'cilium-agent','cilium-operator'}]
                          +[x for x in pod['containers'] if x['name'] not in {'cilium-agent','cilium-operator'}][:3])
                for container in selected:
                    cname=container['name']
                    for previous in ((False,True) if container['restart_count'] else (False,)):
                        key=cname+('-previous' if previous else '-current')
                        result['m23']['details'][name]['logs'][key]=probe(
                            'm23-diagnostic-log','-n','kube-system','logs',name,
                            '--container',cname,'--tail=50',*(['--previous'] if previous else []))
                if name.startswith('cilium-') and not name.startswith('cilium-operator'):
                    result['m23']['details'][name]['status']=probe(
                        'm23-diagnostic-cilium-status','-n','kube-system','exec',name,
                        '--container','cilium-agent','--','cilium','status','--brief')
            node_id=self.data['provision']['node_id']
            mounts=self.docker('m23-node-mounts','exec',node_id,'cat','/proc/self/mountinfo',
                               timeout=5,allow_failure=True)
            result['m23']['cgroup']=dict(namespace=self.data.get('application',{}).get('cgroup_namespace'),
                mounts=[x[:180] for x in mounts.decode('utf-8','replace').splitlines()
                        if 'cgroup' in x][-8:])
            result['m23']['imported_images']=self.data.get('application',{}).get('imported_images',{})
        except Exception:
            result.setdefault('m23',{})['diagnostic_error']='owned_application_diagnostics_incomplete'
        return result

    def reserve_creation(self):
        auth=json.loads(read_private(self.evidence.parent.parent/'m2-3-static/campaign-20261203.json'))
        old=read_private(self.root/'.m2-3-creations.json')
        c.require(auth==dict(campaign='M2.3-20261203',authorized_attempts=3,
                             ledger=CAMPAIGN_LEDGER,
                             original_ledger_sha256=hashlib.sha256(old).hexdigest()),
                  'M2.3 campaign authorization mismatch')
        l.reserve_creation(self.root,self.config['run_id'],CAMPAIGN_LEDGER)

    def prior_cleanup(self):
        for name in ('.m2-3-creations.json',CAMPAIGN_LEDGER):
            path=self.root/name
            if not path.exists():continue
            ledger=json.loads(read_private(path))
            c.require(ledger.get('schema_version')=='aegis.lifecycle.attempts/v1' and
                      type(ledger.get('run_ids')) is list and len(ledger['run_ids'])<=3,
                      'invalid M2.3 creation ledger')
            for run in ledger['run_ids']:
                c.require(type(run) is str and re.fullmatch('[0-9a-f]{32}',run),
                          'invalid prior M2.3 run identity')
                if run==self.config['run_id']:continue
                previous=json.loads(read_private(self.evidence.parent/run/'private.json'))
                c.require(previous['root']==str(self.root) and previous['config']['run_id']==run and
                          previous['config']['docker_daemon_id_sha256']==self.config['docker_daemon_id_sha256'] and
                          previous['state']=='CLEANED' and previous['cleanup']['verified_absent'] is True,
                          'prior M2.3 cleanup unverified')

    def cluster_configuration(self, node):
        value = super().cluster_configuration(node)
        value['networking']['disableDefaultCNI'] = True
        value['networking']['kubeProxyMode'] = 'none'
        return value

    def admit(self, lock):
        result = super().admit(lock)
        c.admit_dependencies(lock, 'M2.3')
        return result

    def acquire_file(self, entry, target, maximum):
        c.require(not target.exists(), 'dependency collision')
        self.admit(c.load_json(c.ROOT/'locks/dependencies-v1.json'))
        with urllib.request.urlopen(entry['source'], timeout=30) as response:
            c.require(response.geturl().startswith(('https://get.helm.sh/', 'https://helm.cilium.io/')),
                      'unapproved dependency redirect')
            started=time.monotonic();parts=[];size=0
            while True:
                c.require(time.monotonic()-started<180,'dependency download deadline')
                chunk=response.read(min(128*1024,maximum+1-size))
                if not chunk:break
                parts.append(chunk);size+=len(chunk)
                c.require(size<=maximum,'dependency download size')
            data=b''.join(parts)
        c.require(len(data) <= maximum and 'sha256:'+hashlib.sha256(data).hexdigest() == entry['digest'],
                  'dependency checksum mismatch')
        fd = os.open(target, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd,'wb') as stream: stream.write(data)
        self.data['m23_dependencies'].append(dict(name=entry['name'],digest=entry['digest'],verified=True,bytes=len(data)))
        self.save()
        return data

    def acquire(self, lock):
        super().acquire(lock)
        entries = {e['name']:e for e in lock['dependencies']}
        archive = self.acquire_file(entries['helm'], self.run/'helm.tgz', 30_000_000)
        with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:
            member=tar.getmember('linux-amd64/helm')
            c.require(member.isfile() and member.size < 100_000_000, 'unsafe Helm archive')
            binary=tar.extractfile(member).read()
        c.require(binary[:5] == b'\x7fELF\x02', 'Helm ELF64 required')
        target=self.run/'bin/helm'
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700)
        with os.fdopen(fd,'wb') as stream:stream.write(binary)
        self.tools['helm']=str(target)
        version=self.invoke('m23-helm-version',[str(target),'version','--short']).decode().strip()
        c.require(version.startswith('v'+entries['helm']['version']+'+'), 'Helm version mismatch')
        self.acquire_file(entries['cilium-chart'],self.run/'cilium.tgz',5_000_000)
        for name in IMAGES:
            entry=entries[name];image=pinned_image(entry)
            self.admit(lock)
            self.docker('m23-image-pull','pull','--platform','linux/amd64',image,timeout=180)
            facts=self.image(image,platform='linux/amd64')
            child=json.loads(c.read_artifact(c.ROOT/'locks','receipts/m21a/'+name+'-'+
                                             entry['platform_digest'].split(':')[1]+'.json'))
            config_digest=child['config']['digest']
            c.require(facts['os']=='linux' and facts['arch']=='amd64' and
                      facts['id'] in {config_digest,entry['platform_digest'],entry['digest']} and
                      any(v.endswith('@'+entry['digest']) or v.endswith('@'+entry['platform_digest'])
                          for v in facts['digests']),
                      'pulled image platform identity mismatch')
            archive=self.run/(name+'.tar')
            c.require(not archive.exists(),'image archive collision')
            self.admit(lock)
            self.docker('m23-image-save','image','save','--platform','linux/amd64',
                        '--output',str(archive),image,timeout=180)
            c.require(archive.is_file() and 0<archive.stat().st_size<self.config['resources']['max_incremental_disk_bytes'],
                      'image archive size invalid')
            manifest_digest=validate_image_archive(archive,config_digest)
            c.require(manifest_digest==entry['platform_digest'],
                      'archive platform manifest differs from pinned receipt')
            self.data['m23_dependencies'].append(dict(name=name,digest=entry['digest'],
                                                      platform_digest=entry['platform_digest'],
                                                      image_id=facts['id'],archive_sha256=sha256_file(archive),
                                                      archive_manifest_digest=manifest_digest,
                                                      verified=True))
            self.save()

    def checked_kube(self, operation, *args, stdin=None, timeout=30):
        c.require(self.data['state'] in {'OWNERSHIP_VERIFIED','READY','TESTING'},
                  'M2.3 Kubernetes operation outside owned lifecycle')
        self.binding();c.require(self.owned_node() is not None,'owned node missing')
        identity=self.kubeconfig_identity()
        c.require(identity['context']==self.data['identity']['context'] and
                  identity['ca_sha256']==self.data['identity']['ca_sha256'],
                  'M2.3 cluster identity changed')
        namespace=json.loads(self.invoke('m23-owner-identity',self.kube_argv(
            'get','namespace','m2-owner-'+self.config['run_id'],'-o','json'),sampled=False))
        c.require(namespace['metadata']['uid']==self.data['owner_uid'] and
                  namespace['metadata']['labels'].get(l.OWNER)==self.config['run_id'],
                  'M2.3 owner namespace changed')
        return self.invoke(operation,self.kube_argv(*args),stdin=stdin,timeout=timeout)

    def wait_workload(self,kind,name,namespace,seconds):
        deadline=time.monotonic()+seconds
        while True:
            obj=json.loads(self.checked_kube('m23-workload-status','-n',namespace,'get',kind,name,
                                             '-o','json'))
            spec=obj['spec'];status=obj.get('status',{})
            current=status.get('observedGeneration',0)>=obj['metadata']['generation']
            if kind=='daemonset':
                desired=status.get('desiredNumberScheduled',0)
                ready=current and desired>0 and status.get('numberReady',0)==desired and status.get('updatedNumberScheduled',0)==desired
                summary=dict(generation=obj['metadata']['generation'],observed=status.get('observedGeneration',0),
                             desired=desired,ready=status.get('numberReady',0),
                             updated=status.get('updatedNumberScheduled',0),
                             available=status.get('numberAvailable',0))
            else:
                desired=spec.get('replicas',1)
                ready=current and desired>0 and status.get('readyReplicas',0)==desired and status.get('updatedReplicas',0)==desired
                summary=dict(generation=obj['metadata']['generation'],observed=status.get('observedGeneration',0),
                             desired=desired,ready=status.get('readyReplicas',0),
                             updated=status.get('updatedReplicas',0),
                             available=status.get('availableReplicas',0))
            key=namespace+'/'+kind+'/'+name
            workloads=self.data['application'].setdefault('workloads',{})
            if workloads.get(key)!=summary:
                workloads[key]=summary;self.save()
            if ready:return
            c.require(time.monotonic()<deadline,
                      'M2.3 workload readiness deadline: '+namespace+'/'+kind+'/'+name)
            time.sleep(2)

    def verify_pod_images(self,selector,name):
        entry=next(e for e in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']
                   if e['name']==name)
        child=json.loads(c.read_artifact(c.ROOT/'locks','receipts/m21a/'+name+'-'+
                                         entry['platform_digest'].split(':')[1]+'.json'))
        allowed=(entry['digest'],entry['platform_digest'],child['config']['digest'])
        expected=IMAGES[name]+':v'+entry['version']+'@'+entry['digest']
        pods=json.loads(self.checked_kube('m23-cilium-pods','-n','kube-system','get','pods',
                                         '-l',selector,'-o','json'))['items']
        c.require(len(pods)==1 and pods[0]['status'].get('phase')=='Running',
                  'Cilium pod not running')
        pod=pods[0]
        observed=[]
        for spec_key,status_key in (('containers','containerStatuses'),('initContainers','initContainerStatuses')):
            specs={v['name']:v for v in pod['spec'].get(spec_key,[])}
            statuses={v['name']:v for v in pod['status'].get(status_key,[])}
            c.require((specs or spec_key=='initContainers') and specs.keys()==statuses.keys(),
                      'Cilium container status missing')
            for container, spec in specs.items():
                image_id=statuses[container].get('imageID','')
                c.require(spec['image']==expected and any(d in image_id for d in allowed),
                          'Cilium runtime image identity mismatch')
                observed.append(dict(name=container,spec_image=spec['image'],image_id=image_id))
        self.data['application'].setdefault('cilium_images',{})[name]=observed
        self.save()

    def after_owner(self):
        lock=c.load_json(c.ROOT/'locks/dependencies-v1.json')
        self.admit(lock)
        raw=self.docker('m23-node-network','inspect',self.data['provision']['node_id'],
                        '--format','{{json .NetworkSettings.Networks}}')
        networks=json.loads(raw)
        c.require(set(networks)=={self.config['cluster_name']},'node network isolation mismatch')
        ip=networks[self.config['cluster_name']]['IPAddress']
        import ipaddress
        parsed=ipaddress.ip_address(ip)
        c.require(parsed.version==4 and parsed.is_private and not parsed.is_loopback and
                  not parsed.is_link_local and not parsed.is_unspecified,
                  'unsafe Cilium API address')
        node_id=self.data['provision']['node_id']
        node_ns=self.docker('m23-node-cgroupns','exec',node_id,'readlink',
                            '/proc/self/ns/cgroup').decode().strip()
        c.require(node_ns.startswith('cgroup:[') and node_ns!=os.readlink('/proc/self/ns/cgroup'),
                  'kind node lacks private cgroup namespace')
        self.data['application']=dict(api_host=ip,cgroup_namespace=node_ns,checks=[],responses={},
                                      imported_images={})
        self.save()
        entries={e['name']:e for e in lock['dependencies']}
        for name in IMAGES:
            self.admit(lock)
            c.require(self.owned_node() is not None,'owned node missing before image load')
            archive=self.run/(name+'.tar')
            c.require(archive.is_file(),'prevalidated image archive missing')
            receipt=next(x for x in self.data['m23_dependencies'] if x['name']==name)
            c.require(sha256_file(archive)==receipt['archive_sha256'],
                      'prevalidated image archive changed')
            output=self.invoke('m23-kind-load-'+name,[self.tools['kind'],'load','image-archive',
                        str(archive),'--name',self.config['cluster_name'],
                        '--nodes',self.config['cluster_name']+'-control-plane'],timeout=180,
                        allow_failure=True)
            record=next(x for x in reversed(self.executor.records) if x['operation']=='m23-kind-load-'+name)
            if record['exit_code']!=0:
                line=output.decode('utf-8','replace').splitlines()[-1][:100] if output else 'no command output'
                line=line.replace(str(self.run),'<run-dir>').replace(str(self.evidence),'<evidence-dir>')
                line=re.sub(r'(?i)(password|token|secret|authorization)[=:][^\s]+',r'\1=<redacted>',line)
                line=re.sub(r'/home/[^\s]+','<private-path>',line)
                raise c.Invalid('M2.3 kind image load failed ('+name+'): '+line)
            imported=self.docker('m23-import-identity','exec',node_id,'ctr','--namespace=k8s.io',
                                 'images','ls','-q',timeout=10).decode().splitlines()
            allowed={pinned_image(entries[name]),IMAGES[name]+'@'+entries[name]['platform_digest'],
                     receipt['archive_manifest_digest']}
            self.data['application']['imported_images'][name]=[x for x in imported if x in allowed]
            c.require(self.data['application']['imported_images'][name],
                      'kind image import identity missing: '+name+'; observed '+
                      ','.join(x[:90] for x in imported if x.startswith(IMAGES[name]) or
                               x==receipt['archive_manifest_digest'])[:100])
            self.save()
            archive.unlink()
        values=c.ROOT/'composition/cilium-values.yaml'
        helm=self.tools['helm']
        common=['--kubeconfig',self.config['kubeconfig'],'--kube-context',self.config['context']]
        settings=['-f',str(values),'--set','k8sServiceHost='+ip,'--set','k8sServicePort=6443']
        chart=str(self.run/'cilium.tgz')
        render=self.invoke('m23-helm-render',[helm,'template','cilium',chart,'--namespace','kube-system',*settings],timeout=30)
        images=exact_rendered_images(render,lock)
        target=self.evidence/'m23-render.yaml'
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(render)
        self.data['application'].update(render_sha256=hashlib.sha256(render).hexdigest(),rendered_images=images)
        self.save()
        self.checked_kube('m23-cilium-preflight','get','namespace','kube-system','-o','name')
        self.binding();c.require(self.owned_node() is not None,'owned node missing before Helm')
        self.kubeconfig_identity()
        self.admit(lock)
        self.invoke('m23-helm-install',[helm,'install','cilium',chart,'--namespace','kube-system',*common,*settings,'--wait=false','--timeout','5m'],timeout=180)
        self.wait_workload('daemonset','cilium','kube-system',300)
        self.verify_pod_images('k8s-app=cilium','cilium-agent')
        self.data['application']['checks'].append('cilium-daemonset-ready')
        self.save()

    def apply_file(self, name):
        path=c.ROOT.parent/'apps/aegis-api'/name
        raw=path.read_bytes()
        c.require(len(raw)<=8192 and b'kind:' in raw,'invalid application fixture')
        self.checked_kube('m23-apply-'+name,'apply','-f','-',stdin=raw,timeout=60)

    def client(self, name, script, image):
        namespace='m2-owner-'+self.config['run_id']
        pod = {'apiVersion':'v1','kind':'Pod',
               'metadata':{'name':name,'namespace':namespace,'labels':{l.OWNER:self.config['run_id']}},
               'spec':{'restartPolicy':'Never','automountServiceAccountToken':False,
                       'securityContext':{'runAsNonRoot':True,'runAsUser':65534,
                                          'seccompProfile':{'type':'RuntimeDefault'}},
                       'containers':[{'name':'probe','image':image,'imagePullPolicy':'IfNotPresent',
                                      'command':['sh','-ec',script],
                                      'resources':{'requests':{'cpu':'10m','memory':'16Mi'},
                                                   'limits':{'cpu':'100m','memory':'64Mi'}},
                                      'securityContext':{'allowPrivilegeEscalation':False,
                                                         'readOnlyRootFilesystem':True,
                                                         'capabilities':{'drop':['ALL']}}}]}}
        self.checked_kube('m23-client-create','apply','-f','-',stdin=json.dumps(pod).encode(),timeout=60)
        deadline=time.monotonic()+180
        while True:
            raw=self.checked_kube('m23-client-status','-n',namespace,'get','pod',name,'-o','json')
            obj=json.loads(raw);phase=obj['status'].get('phase')
            if phase=='Succeeded':break
            c.require(phase not in {'Failed','Unknown'} and time.monotonic()<deadline,
                      'synthetic client did not succeed')
            time.sleep(2)
        raw=self.checked_kube('m23-client-log','-n',namespace,'logs',name,'--container','probe')
        c.require(raw.strip().endswith(b'M23_PASS'), 'synthetic request marker missing')
        lines=raw.decode().splitlines()
        if name.endswith('-a'):
            ready=[json.loads(v[6:]) for v in lines if v.startswith('READY:')]
            info=[json.loads(v[5:]) for v in lines if v.startswith('INFO:')]
            work=[json.loads(v[5:]) for v in lines if v.startswith('WORK:')]
            c.require(len(ready)==len(info)==len(work)==1 and ready[0]=={'status':'ready'} and
                      info[0].get('name')=='aegis-api' and
                      info[0].get('version') in {'v0.1.5','0.1.5'} and
                      re.fullmatch('[0-9a-f]{40}',info[0].get('commit','')) and
                      work[0]=={'input':10,'result':55}, 'application response contract mismatch')
            self.data['application']['responses'].update(ready=ready[0],info=info[0],work=work[0])
        else:
            health=[json.loads(v[7:]) for v in lines if v.startswith('HEALTH:')]
            c.require(health==[{'status':'ok'}], 'direct pod response contract mismatch')
            self.data['application']['responses']['health']=health[0]
        self.data['application']['checks'].append(name+'-requests-passed')
        self.save()

    def in_testing(self):
        self.wait_workload('deployment','cilium-operator','kube-system',180)
        self.verify_pod_images('io.cilium/app=operator','cilium-operator')
        self.data['application']['checks'].append('cilium-operator-ready')
        self.wait_workload('deployment','coredns','kube-system',180)
        self.data['application']['checks'].append('coredns-ready')
        for file in ('namespace.yaml','deployment.yaml','service.yaml'):self.apply_file(file)
        self.wait_workload('deployment','aegis-api','aegis-api',300)
        self.data['application']['checks'].append('aegis-api-ready')
        pod=json.loads(self.checked_kube('m23-app-pods','-n','aegis-api','get','pod',
                                        '-l','app=aegis-api','-o','json'))
        items=pod['items'];c.require(len(items)==1 and items[0]['status'].get('phase')=='Running',
                                    'Aegis API pod not healthy')
        api=next(e for e in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']
                 if e['name']=='aegis-api')
        child=json.loads(c.read_artifact(c.ROOT/'locks','receipts/m21a/aegis-api-'+
                                         api['platform_digest'].split(':')[1]+'.json'))
        config_digest=child['config']['digest']
        spec_image=items[0]['spec']['containers'][0]['image']
        statuses=items[0]['status'].get('containerStatuses',[])
        c.require(spec_image.endswith('@'+api['digest']) and len(statuses)==1 and
                  statuses[0].get('ready') is True and
                  any(d in statuses[0].get('imageID','') for d in
                      (api['digest'],api['platform_digest'],config_digest)),
                  'Aegis API runtime image identity mismatch')
        ip=items[0]['status']['podIP']
        import ipaddress
        c.require(ipaddress.ip_address(ip).is_private,'unsafe application pod IP')
        deadline=time.monotonic()+60
        while True:
            endpoint=json.loads(self.checked_kube('m23-service-endpoint','-n','aegis-api',
                                                  'get','endpoints','aegis-api','-o','json'))
            addresses=[a['ip'] for part in endpoint.get('subsets',[]) for a in part.get('addresses',[])]
            if addresses==[ip]:break
            c.require(time.monotonic()<deadline,'service backend readiness deadline')
            time.sleep(2)
        self.data['application']['pod_ip']=ip
        self.data['application']['image_id']=statuses[0]['imageID']
        self.data['application']['spec_image']=spec_image
        self.save()
        image=pinned_image(next(e for e in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']
                                if e['name']=='network-probe'))
        service='http://aegis-api.aegis-api.svc.cluster.local'
        first=(f'echo READY:$(wget -T 5 -q -O - {service}/readyz); '
               f'echo INFO:$(wget -T 5 -q -O - {service}/api/v1/info); '
               f'echo WORK:$(wget -T 5 -q -O - {service}/api/v1/work?value=10); echo M23_PASS')
        second=f'echo HEALTH:$(wget -T 5 -q -O - http://{ip}:8080/healthz); echo M23_PASS'
        self.client('m23-client-a',first,image)
        self.client('m23-client-b',second,image)


class ApplicationLifecycle(l.Lifecycle):
    def finish(self):
        base=super().finish()
        app=self.b.data.get('application') or {}
        checks=app.get('checks',[])
        required={'cilium-daemonset-ready','cilium-operator-ready','coredns-ready','aegis-api-ready',
                  'm23-client-a-requests-passed','m23-client-b-requests-passed'}
        success=base['outcome']=='PASS' and required <= set(checks) and base['cleanup']['verified_absent']
        result=dict(schema_version='aegis.integration.application/v1',profile='M2.3',
                    run_id=self.b.config['run_id'],candidate=base['execution']['candidate'],
                    base_run_sha256=hashlib.sha256(read_private(self.b.evidence/'run.json')).hexdigest(),
                    lock_sha256=self.b.config['lock_sha256'],checks=checks,
                    rendered_images=app.get('rendered_images',[]),render_sha256=app.get('render_sha256'),
                    dependency_receipts=self.b.data.get('m23_dependencies',[]),
                    responses=app.get('responses',{}),pod_ip=app.get('pod_ip'),
                    spec_image=app.get('spec_image'),image_id=app.get('image_id'),
                    cilium_images=app.get('cilium_images',{}),
                    cleanup_verified=base['cleanup']['verified_absent'],outcome='PASS' if success else 'FAIL')
        write_private(self.b.evidence/'m23.json',result)
        names=(('run.json','observations.json','m23.json')+
               (('m23-render.yaml',) if (self.b.evidence/'m23-render.yaml').exists() else ()))
        manifest=[]
        with tarfile.open(self.b.evidence/'m23-evidence.tar.gz','w:gz') as archive:
            for name in names:
                data=read_private(self.b.evidence/name)
                manifest.append(dict(path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
                entry=tarfile.TarInfo(name);entry.size=len(data);entry.mode=0o600
                archive.addfile(entry,io.BytesIO(data))
        target=self.b.evidence/'m23-evidence.tar.gz';target.chmod(0o600)
        c.require(target.stat().st_size<=self.b.config['resources']['max_evidence_bytes'],
                  'M2.3 compressed evidence limit')
        write_private(self.b.evidence/'m23-receipt.json',dict(
            files=manifest,archive_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
            archive_bytes=target.stat().st_size,upload_status='NOT_RUN'))
        return result


def validate_archive(directory,maximum):
    receipt=json.loads(read_private(directory/'m23-receipt.json'))
    archive=directory/'m23-evidence.tar.gz'
    c.require(archive.stat().st_size==receipt['archive_bytes'] and
              archive.stat().st_size<=maximum and
              hashlib.sha256(archive.read_bytes()).hexdigest()==receipt['archive_sha256'],
              'M2.3 archive integrity mismatch')
    expected={'run.json','observations.json','m23.json','m23-render.yaml'}
    c.require({x['path'] for x in receipt['files']}==expected and len(receipt['files'])==4,
              'M2.3 artifact inventory mismatch')
    with tarfile.open(archive,'r:gz') as bundle:
        members=bundle.getmembers()
        c.require({m.name for m in members}==expected and len(members)==4 and
                  all(m.isfile() and m.size<=2*1024**2 for m in members),
                  'M2.3 archive members unsafe')
        for item in receipt['files']:
            data=read_private(directory/item['path'])
            c.require(len(data)==item['bytes'] and hashlib.sha256(data).hexdigest()==item['sha256'] and
                      bundle.extractfile(item['path']).read()==data,
                      'M2.3 artifact mismatch')


def validate_result(record,config):
    validate_archive(record.parent,config['resources']['max_evidence_bytes'])
    base=json.loads(read_private(record.parent/'run.json'))
    result=json.loads(read_private(record.parent/'m23.json'))
    c.require(result['schema_version']=='aegis.integration.application/v1' and
              result['profile']=='M2.3' and result['run_id']==config['run_id'] and
              result['lock_sha256']==config['lock_sha256'], 'application evidence identity mismatch')
    c.require(result['base_run_sha256']==hashlib.sha256(read_private(record.parent/'run.json')).hexdigest(),
              'base lifecycle evidence changed')
    c.require(l.validate_execution_evidence(base,record.parent,config), 'base lifecycle invalid')
    c.require(result['candidate']==base['execution']['candidate'] and
              result['cleanup_verified'] and result['outcome']=='PASS', 'application qualification failed')
    c.require({'cilium-daemonset-ready','cilium-operator-ready','coredns-ready','aegis-api-ready',
               'm23-client-a-requests-passed','m23-client-b-requests-passed'} <= set(result['checks']),
              'missing application checks')
    commands=base['execution']['commands']
    operations={'m23-helm-render','m23-cilium-preflight','m23-helm-install',
                'm23-node-cgroupns','m23-image-save',*(('m23-kind-load-'+name) for name in IMAGES),
                'm23-workload-status','m23-cilium-pods','m23-apply-namespace.yaml',
                'm23-apply-deployment.yaml','m23-apply-service.yaml',
                'm23-app-pods','m23-service-endpoint','m23-client-create',
                'm23-client-status','m23-client-log'}
    c.require(operations<={x['operation'] for x in commands if x['exit_code']==0 and
                             not x['timed_out'] and not x['truncated'] and not x['interrupted']},
              'M2.3 command evidence incomplete')
    c.require(sum(x['operation']=='m23-client-create' and x['exit_code']==0 for x in commands)==2 and
              sum(x['operation']=='m23-client-log' and x['exit_code']==0 for x in commands)==2,
              'two synthetic clients not observed')
    entries={e['name']:e for e in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']}
    deps={x['name']:x for x in result['dependency_receipts']}
    c.require(set(deps)=={'helm','cilium-chart',*IMAGES} and
              all(v['verified'] and v['digest']==entries[k]['digest'] for k,v in deps.items()),
              'M2.3 dependency receipts incomplete')
    c.require(set(result['rendered_images'])=={IMAGES[n]+':v'+entries[n]['version']+'@'+entries[n]['digest']
                                                for n in ('cilium-agent','cilium-operator')} and
              re.fullmatch('[0-9a-f]{64}',result['render_sha256']),
              'M2.3 rendered image closure mismatch')
    render=read_private(record.parent/'m23-render.yaml')
    c.require(hashlib.sha256(render).hexdigest()==result['render_sha256'] and
              exact_rendered_images(render,c.load_json(c.ROOT/'locks/dependencies-v1.json'))==result['rendered_images'],
              'M2.3 retained Cilium render mismatch')
    c.require(set(result['cilium_images'])=={'cilium-agent','cilium-operator'},
              'Cilium runtime image observations missing')
    for name,observed in result['cilium_images'].items():
        entry=entries[name]
        child=json.loads(c.read_artifact(c.ROOT/'locks','receipts/m21a/'+name+'-'+
                                         entry['platform_digest'].split(':')[1]+'.json'))
        allowed=(entry['digest'],entry['platform_digest'],child['config']['digest'])
        expected=IMAGES[name]+':v'+entry['version']+'@'+entry['digest']
        c.require(observed and all(v['spec_image']==expected and
                                   any(d in v['image_id'] for d in allowed) for v in observed),
                  'Cilium runtime image identity mismatch')
    api=entries['aegis-api']
    child=json.loads(c.read_artifact(c.ROOT/'locks','receipts/m21a/aegis-api-'+
                                     api['platform_digest'].split(':')[1]+'.json'))
    c.require(result['spec_image'].endswith('@'+api['digest']) and
              any(d in result['image_id'] for d in
                  (api['digest'],api['platform_digest'],child['config']['digest'])),
              'M2.3 application image identity mismatch')
    responses=result['responses'];info=responses.get('info',{})
    c.require(responses.get('ready')=={'status':'ready'} and
              responses.get('health')=={'status':'ok'} and
              responses.get('work')=={'input':10,'result':55} and
              info.get('name')=='aegis-api' and info.get('version') in {'v0.1.5','0.1.5'} and
              re.fullmatch('[0-9a-f]{40}',info.get('commit','')),
              'M2.3 application responses invalid')
    return True


def main(argv=None):
    parser=argparse.ArgumentParser(description='Owned M2.3 application lifecycle')
    parser.add_argument('operation',choices=['run','validate','cleanup'])
    parser.add_argument('--config',required=True);parser.add_argument('--root',required=True)
    parser.add_argument('--record',required=True);parser.add_argument('--authorize-runtime',action='store_true')
    args=parser.parse_args(argv)
    config=json.loads(read_private(args.config));c.validate_config(config,args.root)
    record=Path(args.record)
    if args.operation=='validate':return 0 if validate_result(record,config) else 1
    c.require(args.authorize_runtime,'explicit runtime authorization required')
    import subprocess
    common=Path(subprocess.check_output(['git','-C',str(c.ROOT.parent),'rev-parse',
                                          '--path-format=absolute','--git-common-dir'],text=True).strip())
    c.require(record==common/'m2-3-runtime-evidence'/config['run_id']/'private.json',
              'runtime journal must stay in private shared metadata')
    with l.exclusive(args.root):
        backend=ApplicationBackend(config,args.root,record)
        if args.operation=='cleanup':return 0 if l.recover(backend)['verified_absent'] else 3
        result=ApplicationLifecycle(backend,c.load_json(c.ROOT/'locks/dependencies-v1.json')).execute()
        return 0 if result['outcome']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())
