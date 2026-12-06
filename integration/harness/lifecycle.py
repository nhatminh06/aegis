"""Reviewed local lifecycle adapter. Runtime entrypoints require explicit authorization."""
import argparse
import io
import tarfile
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import time
import traceback
import urllib.request

from integration.harness import contracts as c
from integration.harness.runtime import (CommandFailure, Executor, Interrupted, Sampler,
                                         filesystem, private_dir, read_private, utc, write_private, daemon_budget, allocated_blocks)

STATES = {
    None: {"PREFLIGHT"}, "PREFLIGHT": {"ADMITTED", "BLOCKED", "FAILED"},
    "ADMITTED": {"PROVISIONING", "FAILED", "BLOCKED"},
    "PROVISIONING": {"CREATED", "FAILED"}, "CREATED": {"OWNERSHIP_VERIFIED", "FAILED"},
    "OWNERSHIP_VERIFIED": {"READY", "FAILED"}, "READY": {"TESTING", "FAILED"},
    "TESTING": {"CLEANUP", "FAILED"}, "FAILED": {"CLEANUP"}, "BLOCKED": {"CLEANUP"},
    "PREFLIGHT_CLEANUP": {"CLEANUP"}, "CLEANUP": {"CLEANED", "CLEANUP_UNVERIFIED"},
    "CLEANUP_UNVERIFIED": {"CLEANUP"}, "CLEANED": {"CLEANUP"},
}
EXPERIMENTS = {"nominal", "readiness-failure", "interruption"}
OWNER = "aegis.integration/run-id"


class InjectedReadinessFailure(CommandFailure):
    pass


def config_for(root, run_id, daemon_hash, m25=False):
    """Offline configuration generation only; no observations or allocations."""
    policy = c.load_json(c.ROOT / "config/resource-policy-v1.json")
    baseline = c.inspect_checkout(c.ROOT.parent)
    directory = Path(root) / run_id
    config = dict(schema_version="aegis.integration.input/v1", repository=c.REPOSITORY,
                candidate_commit=baseline["commit"], candidate_tree=baseline["tree"],
                harness_revision=baseline["commit"], run_id=run_id,
                cluster_name="aegis-ci-"+run_id, context="kind-aegis-ci-"+run_id,
                run_dir=str(directory), kubeconfig=str(directory/"kubeconfig"), artifacts=str(directory/"artifacts"),
                kind_config=str(directory/"kind.yaml"), ownership_marker="aegis.integration/v1:"+run_id,
                docker_context="aegis-m2-local", docker_endpoint="unix:///var/run/docker.sock",
                docker_daemon_id_sha256=daemon_hash, os="linux", architecture="amd64",
                lock_reference="integration/locks/dependencies-v1.json",
                lock_sha256=c.fingerprint(c.load_json(c.ROOT/"locks/dependencies-v1.json")),
                resources={k:policy[k] for k in ("min_cpus", "min_memory_bytes", "min_disk_bytes", "max_incremental_disk_bytes", "reserve_disk_bytes", "max_evidence_bytes", "retention_days")},
                timeouts=dict(job_seconds=2100, workload_seconds=1500, diagnostics_seconds=120, cleanup_seconds=180, upload_seconds=120, slack_seconds=180),
                test_selection=list(c.LIFECYCLE_TESTS), execution_mode="runtime-plan")
    if m25:
        config['m25_resource_contract'] = 'monitored-memory-v1'
        config['resources']['min_memory_bytes'] = 2 * 1024**3
    return config


def candidate_fingerprint():
    root = c.ROOT.parent
    facts = c.inspect_checkout(root)
    # Only Git-visible candidate files; private metadata, credentials and ignored caches are excluded.
    import subprocess
    names = subprocess.check_output(["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"], text=True).splitlines()
    rows = []
    for name in sorted(set(names)):
        path = c.safe_path(str(root/name), root)
        rows.append(dict(path=name, sha256=hashlib.sha256(path.read_bytes()).hexdigest(), mode=path.stat().st_mode&0o777))
    return dict(baseline_commit=facts["commit"], baseline_tree=facts["tree"], uncommitted=not facts["clean"],
                candidate_sha256=c.fingerprint(rows), harness_sha256=c.fingerprint([
                    dict(path=str(p.relative_to(c.ROOT)), sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                    for p in sorted((c.ROOT/"harness").glob("*.py"))]), remote_fetchability="UNVERIFIED")


def kind_configuration(config, node):
    value = c.load_json(c.ROOT/"kind/lifecycle.json")
    value["name"] = config["cluster_name"]
    value["nodes"][0].update(image="docker.io/kindest/node@"+node["digest"], labels={OWNER:config["run_id"]})
    return value


def validate_node_image_identity(node, receipt, index_facts, platform_facts):
    config_id = receipt['config']['digest']
    c.require(index_facts['id'] in {node['digest'],config_id} and platform_facts['id'] in {node['platform_digest'],config_id} and platform_facts['os'] == 'linux' and platform_facts['arch'] == 'amd64', 'retrieved node identity mismatch')
    c.require(any(ref.endswith('@'+node['digest']) or ref.endswith('@'+node['platform_digest']) for ref in index_facts['digests']), 'node repository digest mismatch')
    return platform_facts['id']


def supports_platform_image_inspect(version):
    match = re.fullmatch(r'(\d+)\.(\d+)\.\d+(?:[-+][A-Za-z0-9.-]+)?', version)
    c.require(match is not None, 'Docker server version unrecognized')
    return (int(match[1]), int(match[2])) >= (28, 1)


class Backend:
    """Only fixed lifecycle operations; never imports normal Kubernetes configuration."""
    allow_development_memory_exception = False
    allow_m25_resource_contract = False
    allow_m26_network_profile = False
    def __init__(self, config, root, record, executor=None):
        self.config, self.root, self.record = config, Path(root), Path(record)
        c.validate_config(config, self.root)
        c.require(not config.get("development_resource_exception") or self.allow_development_memory_exception,
                  "development memory exception forbidden in this runtime profile")
        c.require(not config.get("m25_resource_contract") or self.allow_m25_resource_contract,
                  "M2.5 resource contract forbidden in this runtime profile")
        c.require(not config.get("m26_network_profile") or self.allow_m26_network_profile,
                  "M2.6 network profile forbidden in this runtime profile")
        c.require(config["docker_context"] == "aegis-m2-local", "unapproved runtime Docker context")
        self.run = Path(config["run_dir"])
        self.evidence = self.record.parent
        c.require(not self.evidence.is_relative_to(self.run), "durable evidence outside runtime scratch required")
        private_dir(self.evidence)
        self.env = {"PATH":"/usr/bin:/bin", "LANG":"C.UTF-8", "HOME":str(self.evidence/"control"),
                    "DOCKER_CONFIG":str(self.evidence/"control/.docker"), "KUBECONFIG":config["kubeconfig"],
                    "DOCKER_CONTEXT":"aegis-m2-local", "KIND_EXPERIMENTAL_PROVIDER":"docker",
                    "KIND_EXPERIMENTAL_DOCKER_NETWORK":config["cluster_name"]}
        self.executor = executor or Executor(self.env)
        self.data = dict(config=config, root=str(root), state=None, transitions=[], identity=None,
                         node_uid=None, owner_uid=None, provision=None, network=None, cleanup=None,
                         dependencies=[], image_preexisting=None, failure=None)
        self.tools = {"docker":"/usr/bin/docker"}
        self.tick = None
        self.origin = time.monotonic()
        self.data.update(schema_version='aegis.lifecycle.journal/v1',clock_origin=self.origin)
        self.cleanup_deadline = None
        self.startup_deadline = None
        self.active_deadlines = []

    def paths(self):
        c.validate_config(self.config, self.root)
        if not self.run.exists() and (self.data.get("cleanup") or {}).get("verified_absent"):
            return
        s = self.run.stat()
        c.require(s.st_uid == os.getuid() and s.st_mode&0o777 == 0o700, "run directory ownership/mode")
        for key in ("kubeconfig", "kind_config", "artifacts"):
            c.safe_path(self.config[key], self.run)

    def cluster_configuration(self, node):
        return kind_configuration(self.config, node)

    def after_owner(self):
        pass

    def in_testing(self):
        pass

    def reserve_creation(self):
        reserve_creation(self.root,self.config['run_id'])

    def initialize(self, resume=False):
        if resume:
            self.data = json.loads(read_private(self.record))
            required={'schema_version','clock_origin','config','root','state','transitions','identity','node_uid','owner_uid','provision','network','cleanup','dependencies','image_preexisting','failure'}
            optional={'admissions','first_admission_elapsed_ms','docker_version','image_id','diagnostics',
                      'application','m23_dependencies'}
            c.require(required <= self.data.keys() and not self.data.keys()-required-optional and self.data['schema_version']=='aegis.lifecycle.journal/v1', 'invalid lifecycle journal')
            origin=self.data['clock_origin']
            c.require(type(origin) in {int,float} and math.isfinite(origin) and 0 <= origin <= time.monotonic(), 'monotonic clock epoch changed')
            self.origin=origin
            c.require(self.data["config"] == self.config and self.data["root"] == str(self.root), "journal/config mismatch")
            self.tools.update({n:str(self.run/"bin"/n) for n in ("kind","kubectl")})
        else:
            c.require(not self.record.exists() and not self.run.exists(), "run collision")
            self.run.mkdir(mode=0o700)
        self.paths()
        if self.run.exists():
            for path in (self.run/"bin", Path(self.config["artifacts"])):
                private_dir(path)
        # Mirror only the approved endpoint metadata, never auth.json or personal credentials.
        ctx = self.evidence/"control/.docker/contexts/meta"/hashlib.sha256(b"aegis-m2-local").hexdigest()
        private_dir(ctx)
        metadata = dict(Name="aegis-m2-local", Metadata={}, Endpoints={"docker":dict(Host=self.config["docker_endpoint"],SkipTLSVerify=False)})
        if not (ctx/"meta.json").exists():
            write_private(ctx/"meta.json",metadata)
        c.require(json.loads(read_private(ctx/"meta.json")) == metadata, "context mirror mismatch")
        if not resume:
            self.save()

    def save(self):
        write_private(self.record,self.data)

    def transition(self, state):
        c.require(state in STATES.get(self.data["state"],set()), "invalid lifecycle transition")
        self.data["state"] = state
        self.data["transitions"].append(dict(state=state, observed_at=utc(),elapsed_ms=max(0,int((time.monotonic()-self.origin)*1000))))
        self.save()

    def invoke(self, op, argv, timeout=20, stdin=None, allow_failure=False, sampled=True):
        self.paths()
        phases={'node-pull':'ADMITTED','network-create':'PROVISIONING','kind-create':'PROVISIONING','owned-node-remove':'CLEANUP','owned-network-remove':'CLEANUP'}
        if op in phases:c.require(self.data['state']==phases[op], 'operation lifecycle state mismatch')
        if op in {'node-pull','network-create','kind-create'}:
            c.require(self.data.get('admissions'), 'fresh admission before mutation')
            c.validate_resources(self.data['admissions'][-1],self.config['resources'],datetime.now(timezone.utc),self.config)
        if self.startup_deadline is not None:
            timeout = min(timeout,self.startup_deadline-time.monotonic())
        if self.active_deadlines:
            timeout = min(timeout,min(self.active_deadlines)-time.monotonic())
        c.require(timeout > 0, 'operation deadline')
        if self.cleanup_deadline is not None:
            timeout = min(timeout, self.cleanup_deadline-time.monotonic())
            c.require(timeout > 0, "cleanup deadline")
        index = len(self.executor.records)
        self.active_deadlines.append(time.monotonic()+timeout)
        try:
            return self.executor.run(op,argv,timeout=timeout,stdin=stdin,
                                     tick=self.tick if sampled else None,allow_failure=allow_failure)
        finally:
            self.active_deadlines.pop()
            if len(self.executor.records) > index:
                self.executor.records[index]["argv"] = [v.replace(str(self.run),"<run-dir>").replace(str(self.evidence),"<evidence-dir>") for v in argv]

    def binding(self):
        self.paths()
        ctx = self.evidence/'control/.docker/contexts/meta'/hashlib.sha256(b'aegis-m2-local').hexdigest()/'meta.json'
        metadata = json.loads(read_private(ctx))
        c.require(metadata['Name']=='aegis-m2-local' and metadata['Endpoints']['docker']['Host']==self.config['docker_endpoint'], 'Docker endpoint changed')
        raw = self.invoke("daemon-identity",[self.tools["docker"],"--context","aegis-m2-local","info","--format",'{"id":{{json .ID}},"cpus":{{json .NCPU}},"memory":{{json .MemTotal}},"root":{{json .DockerRootDir}},"os":{{json .OSType}},"arch":{{json .Architecture}},"kernel":{{json .KernelVersion}},"name":{{json .Name}},"version":{{json .ServerVersion}}}'], sampled=False)
        facts = json.loads(raw)
        c.require(hashlib.sha256(facts["id"].encode()).hexdigest() == self.config["docker_daemon_id_sha256"], "daemon identity mismatch")
        c.require(facts["os"] == "linux" and facts["arch"] == "x86_64" and facts["kernel"] == os.uname().release and facts["name"] == os.uname().nodename, "native local daemon required")
        self.data["docker_version"] = facts["version"]
        return facts

    def docker(self, op, *args, timeout=20, allow_failure=False):
        allowed = {'owned-stats':('stats',), 'node-pull':('pull',), 'image-identity':('image','inspect'),
                   'owned-node-discovery':('ps',), 'node-identity':('inspect',), 'preexisting-node-metadata':('ps',),
                   'preexisting-volume-identifiers':('volume','ls'), 'network-collision-check':('network','ls'),
                   'network-create':('network','create'), 'owned-node-remove':('rm',), 'owned-volume-absence':('volume','ls'),
                   'partial-network-discovery':('network','ls'), 'owned-network-discovery':('network','ls'),
                   'owned-network-identity':('network','inspect'), 'owned-network-remove':('network','rm'),
                   'owned-network-absence':('network','ls'),
                   'm23-node-network':('inspect',), 'm23-node-cgroupns':('exec',),
                   'm23-node-mounts':('exec',), 'm23-cri-pull':('exec',),
                   'm23-cri-inspect':('exec',), 'm25-memory-events':('exec',)}
        c.require(op in allowed and args[:len(allowed[op])]==allowed[op], 'unsupported Docker operation')
        c.require(not set(args)&{'--context','--host','-H','--config'}, 'Docker connection overrides forbidden')
        self.binding()
        return self.invoke(op,[self.tools["docker"],"--context","aegis-m2-local",*args],timeout,allow_failure=allow_failure)

    def probe(self):
        f = self.binding()
        mem = {k:int(v.split()[0])*1024 for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines()) if k in {"MemTotal","MemAvailable"}}
        c.require(f["memory"] == mem["MemTotal"], "unqualified daemon memory allocation")
        scratch, docker = filesystem(self.root), filesystem(f["root"])
        docker_available, docker_cpus = daemon_budget(mem["MemAvailable"],f["cpus"])
        obs = dict(observed_at=utc(), measurement_scope="host-native", logical_cpus=len(os.sched_getaffinity(0)),
                   host_memory_bytes=mem["MemTotal"], available_memory_bytes=mem["MemAvailable"], available_disk_bytes=scratch["available_bytes"],
                   docker_cpus=docker_cpus, docker_memory_bytes=f["memory"], docker_available_memory_bytes=docker_available,
                   docker_available_disk_bytes=docker["available_bytes"],docker_context="aegis-m2-local",docker_endpoint=self.config["docker_endpoint"],
                   docker_daemon_id_sha256=self.config["docker_daemon_id_sha256"],docker_os="linux",docker_architecture="amd64")
        return dict(observation=obs,available_memory_bytes=min(mem["MemAvailable"],docker_available),scratch_capacity_bytes=scratch["capacity_bytes"],docker_capacity_bytes=docker["capacity_bytes"],scratch_allocated_bytes=allocated_blocks(self.run) if self.run.exists() else 0,scratch_available_bytes=scratch["available_bytes"],
                    docker_available_disk_bytes=docker["available_bytes"],scratch_backing_sha256=scratch["backing_sha256"],docker_backing_sha256=docker["backing_sha256"],
                    cpu_time_ms=int(time.process_time()*1000), owned_container_memory_bytes=self.owned_stats())

    def owned_stats(self):
        p = self.data.get("provision")
        if not p or not p.get("node_id"):
            return None
        node = self.owned_node()
        if node is None:
            return None
        c.require(not node["oom_killed"], "owned node OOM killed")
        # Owned-container cgroup counters only, no logs, environment or mount contents.
        text = self.docker("owned-stats","stats","--no-stream","--format",'{{.MemUsage}}',node["id"]).decode().strip()
        match = re.fullmatch(r"([0-9.]+)([A-Za-z]+) / .*",text)
        c.require(match is not None, "owned memory units unknown")
        units = {"B":1,"kB":1000,"MB":1000**2,"GB":1000**3,"KiB":1024,"MiB":1024**2,"GiB":1024**3}
        c.require(match[2] in units, "owned memory units unsupported")
        return int(float(match[1])*units[match[2]])

    def prior_cleanup(self):
        path=self.root/'.m2-2b-creations.json'
        if not path.exists():return
        ledger=json.loads(read_private(path))
        c.require(ledger.get('schema_version')=='aegis.lifecycle.attempts/v1' and type(ledger.get('run_ids')) is list, 'invalid prior-run ledger')
        for run in ledger['run_ids']:
            c.require(type(run) is str and re.fullmatch('[0-9a-f]{32}',run), 'invalid prior run identity')
            if run == self.config['run_id']:continue
            previous=json.loads(read_private(self.evidence.parent/run/'private.json'))
            c.require(previous['root']==str(self.root) and previous['config']['run_id']==run and previous['config']['docker_daemon_id_sha256']==self.config['docker_daemon_id_sha256'], 'prior run binding mismatch')
            c.require(previous['state']=='CLEANED' and previous['cleanup']['verified_absent'] is True, 'prior cleanup unverified')

    def admit(self, lock):
        self.prior_cleanup()
        sample = self.probe()
        elapsed=max(0,int((time.monotonic()-self.origin)*1000))
        # Capacity is a pre-allocation gate; the sampler enforces runtime pressure limits.
        c.lifecycle_admission(self.config,lock,sample["observation"],self.root,datetime.now(timezone.utc),
                              startup_floor=not (self.data.get('provision') or {}).get('creation_attempted',False))
        self.data.setdefault("first_admission_elapsed_ms",elapsed)
        self.data.setdefault("admissions",[]).append(sample["observation"])
        self.save()
        return sample

    def acquire(self, lock):
        c.require(self.data['state']=='ADMITTED', 'acquisition lifecycle state')
        c.admit_dependencies(lock,"M2.2")
        entries = {e["name"]:e for e in lock["dependencies"]}
        for name in ("kind","kubectl"):
            self.admit(lock)
            entry = entries[name]
            target = self.run/"bin"/name
            c.require(not target.exists(), "binary collision")
            digest = hashlib.sha256()
            started = time.monotonic()
            with urllib.request.urlopen(entry["source"],timeout=20) as response:
                url = response.geturl()
                c.require(url.startswith(("https://github.com/","https://release-assets.githubusercontent.com/","https://dl.k8s.io/","https://cdn.dl.k8s.io/")), "download redirect not approved")
                fd = os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as stream:
                    size = 0
                    while True:
                        chunk = response.read(128*1024)
                        if not chunk: break
                        size += len(chunk)
                        c.require(size <= 200*1024**2 and time.monotonic()-started < 180,"download bound")
                        stream.write(chunk);digest.update(chunk)
                        if self.tick:self.tick()
            c.require("sha256:"+digest.hexdigest() == entry["digest"],"dependency checksum mismatch")
            target.chmod(0o700)
            c.require(target.read_bytes()[:5] == b"\x7fELF\x02", "ELF64 executable required")
            self.tools[name] = str(target)
            if name == "kind":
                version = self.invoke("kind-version",[str(target),"version"]).decode()
                c.require("v"+entry["version"] in version and "linux/amd64" in version,"kind version/platform mismatch")
            else:
                version = json.loads(self.invoke("kubectl-version",[str(target),"--kubeconfig",self.config["kubeconfig"],"--context",self.config["context"],"version","--client=true","-o","json"]))["clientVersion"]
                c.require(version["gitVersion"] == "v"+entry["version"] and version["platform"] == "linux/amd64","kubectl version/platform mismatch")
            self.data["dependencies"].append(dict(name=name,version=entry["version"],digest=entry["digest"],verified=True))
            self.save()
        self.admit(lock)
        node = entries["node"]
        image = "docker.io/kindest/node@"+node["digest"]
        before = self.image(image,missing_ok=True)
        self.data["image_preexisting"] = before is not None
        self.save()
        self.docker("node-pull","pull","--platform","linux/amd64",image,timeout=180)
        image_facts = self.image(image)
        platform_facts = self.image(image,platform="linux/amd64")
        receipt = json.loads(c.read_artifact(c.ROOT/"locks",'receipts/m21a/node-'+node["platform_digest"].split(':')[1]+'.json'))
        self.data["image_id"] = validate_node_image_identity(node,receipt,image_facts,platform_facts)
        self.data["dependencies"].append(dict(name="node",version=node["version"],digest=node["digest"],platform_digest=node["platform_digest"],image_id=platform_facts["id"],verified=True))
        self.save()

    def image(self, image, missing_ok=False, platform=None):
        # Docker 28.0 lacks API 1.49; the pinned-platform pull and identity/arch checks still bind the image.
        flag = ('--platform',platform) if platform and supports_platform_image_inspect(self.data['docker_version']) else ()
        args = ("image","inspect",*flag,image,"--format",'{"id":{{json .Id}},"digests":{{json .RepoDigests}},"os":{{json .Os}},"arch":{{json .Architecture}}}')
        raw = self.docker("image-identity",*args,allow_failure=missing_ok)
        if next(r for r in reversed(self.executor.records) if r["operation"] == "image-identity")["exit_code"]:
            c.require(missing_ok and b"No such image" in raw,"image inspection failed")
            return None
        return json.loads(raw)

    def nodes(self):
        raw = self.docker("owned-node-discovery","ps","-a","--filter","label=io.x-k8s.kind.cluster="+self.config["cluster_name"],"--no-trunc","--format",'{{.ID}}')
        ids = raw.decode().split()
        c.require(len(ids) <= 1 and all(re.fullmatch(c.SHA256,i) for i in ids), "unexpected cluster container set")
        return ids

    def preexisting_nodes(self):
        raw = self.docker("preexisting-node-metadata","ps","-a","--filter","label=io.x-k8s.kind.cluster","--no-trunc","--format",'{"id":{{json .ID}},"cluster":{{json (.Label "io.x-k8s.kind.cluster")}}}')
        prior = [json.loads(line) for line in raw.splitlines()]
        c.require(all(type(x) is dict and type(x.get('id')) is str and re.fullmatch(c.SHA256,x['id']) and type(x.get('cluster')) is str and x['cluster'] for x in prior), 'invalid preexisting node metadata')
        return prior

    def inspect_node(self, id):
        return json.loads(self.docker("node-identity","inspect",id,"--format",'{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"created":{{json .Created}},"labels":{{json .Config.Labels}},"volumes":{{json .Mounts}},"oom_killed":{{json .State.OOMKilled}},"ports":{{json .NetworkSettings.Ports}}}'))

    def owned_node(self):
        proof = self.data.get("provision")
        c.require(proof is not None and proof["pre_absent"] is True and proof["run_id"] == self.config["run_id"], "precreation proof absent")
        ids = self.nodes()
        if not ids:return None
        node = self.inspect_node(ids[0])
        c.require(node["name"] == '/'+self.config["cluster_name"]+'-control-plane' and node["labels"].get("io.x-k8s.kind.cluster") == self.config["cluster_name"] and node["labels"].get("io.x-k8s.kind.role") == "control-plane", "node ownership labels mismatch")
        c.require(node["image"] in {proof["image_id"],proof.get("index_id"),proof.get("config_id")} and node["id"] not in proof["pre_ids"], "node image/preexisting mismatch")
        c.require(datetime.fromisoformat(node["created"].replace('Z','+00:00')) >= c.timestamp(proof["started_at"]), "node predates run")
        c.require(not proof.get("node_id") or node["id"] == proof["node_id"], "node replacement")
        volumes = [v["Name"] for v in node["volumes"] if v["Type"] == "volume"]
        c.require(all(re.fullmatch(c.SHA256,v) for v in volumes), "only new anonymous volumes are eligible")
        c.require(all(hashlib.sha256(v.encode()).hexdigest() not in proof["pre_volume_hashes"] for v in volumes), "preexisting volume cleanup forbidden")
        bindings=node['ports'].get('6443/tcp') or []
        c.require(len(bindings)<=1 and all(x['HostIp']=='127.0.0.1' and x['HostPort'].isdigit() and 1<=int(x['HostPort'])<=65535 for x in bindings), 'unsafe node API port binding')
        proof.update(api_port_observed=True,api_port=int(bindings[0]['HostPort']) if bindings else None)
        proof.update(node_id=node["id"],volumes=volumes)
        self.save()
        return node

    def provision(self, lock):
        c.require(self.data['state']=='PROVISIONING', 'provisioning lifecycle state')
        self.startup_deadline = time.monotonic()+720
        self.admit(lock)
        c.require(not self.nodes(), "cluster collision")
        prior = self.preexisting_nodes()
        c.require(not any(x["cluster"].startswith('aegis-ci-') for x in prior), "another disposable run remains")
        volumes = self.docker("preexisting-volume-identifiers","volume","ls","--format",'{{.Name}}').decode().split()
        c.require(not self.docker("network-collision-check","network","ls","--filter","name=^"+self.config["cluster_name"]+"$","--format","{{.ID}}").strip(), "network collision")
        node = next(e for e in lock["dependencies"] if e["name"] == "node")
        self.data["provision"] = dict(creation_attempted=False,api_port_observed=False,api_port=None,network_pre_absent=True,run_id=self.config["run_id"],pre_absent=True,pre_ids=[x["id"] for x in prior],pre_volume_hashes=[hashlib.sha256(v.encode()).hexdigest() for v in volumes],image_id=self.data["image_id"],index_id=node["digest"],config_id=json.loads(c.read_artifact(c.ROOT/"locks",'receipts/m21a/node-'+node["platform_digest"].split(':')[1]+'.json'))["config"]["digest"],started_at=utc(),node_id=None,volumes=[])
        self.save()
        self.admit(lock)
        self.reserve_creation()
        # A dedicated labeled network avoids cleanup of the shared kind network.
        network = self.docker("network-create","network","create","--label",OWNER+'='+self.config["run_id"],self.config["cluster_name"]).decode().strip()
        c.require(re.fullmatch(c.SHA256,network), "invalid network identity")
        self.data["network"] = network
        self.save()
        write_private(self.config["kind_config"],self.cluster_configuration(node))
        self.admit(lock)
        self.binding()
        self.data["provision"]["creation_attempted"]=True
        self.save()
        self.invoke("kind-create",[self.tools["kind"],"create","cluster","--name",self.config["cluster_name"],"--config",self.config["kind_config"],"--kubeconfig",self.config["kubeconfig"],"--image","docker.io/kindest/node@"+node["digest"],"--wait","0s"],timeout=300)
        c.require(self.owned_node() is not None,"created node missing")

    def kubeconfig_identity(self):
        self.paths()
        data = read_private(self.config["kubeconfig"])
        # Only the run-generated kubeconfig is read. Its ephemeral client key never leaves memory.
        ca = re.findall(rb'^\s+certificate-authority-data: ([A-Za-z0-9+/=]+)\s*$',data,re.M)
        c.require(len(ca)==1 and b'exec:' not in data and b'auth-provider:' not in data and b'certificate-authority:' not in data and b'client-key:' not in data and b'client-certificate:' not in data, "unsafe kubeconfig authentication")
        raw = self.invoke("kubeconfig-identity",self.kube_argv('config','view','--minify','-o','json'),sampled=False)
        view = json.loads(raw)
        c.require(view["current-context"] == self.config["context"] and len(view["contexts"]) == len(view["clusters"]) == len(view["users"]) == 1,"context isolation mismatch")
        c.require(view['contexts'][0]['name'] == view['clusters'][0]['name'] == view['users'][0]['name'] == self.config['context'], 'kubeconfig identity names')
        c.require(view['contexts'][0]['context'] == dict(cluster=self.config['context'],user=self.config['context']), 'kubeconfig context references')
        c.require(set(view['users'][0]['user']) == {'client-certificate-data','client-key-data'}, 'unsafe kubeconfig user authentication')
        cluster = view["clusters"][0]["cluster"]
        c.require(set(cluster) <= {'server','certificate-authority-data'}, 'unexpected cluster connection options')
        c.require(not cluster.get("insecure-skip-tls-verify") and not cluster.get("proxy-url") and re.fullmatch(r'https://127\.0\.0\.1:[0-9]{1,5}',cluster["server"]), "unsafe API endpoint")
        identity = dict(context=self.config["context"],api_endpoint=cluster["server"],ca_sha256=hashlib.sha256(base64.b64decode(ca[0],validate=True)).hexdigest(),node_id=self.data["provision"]["node_id"],docker_context="aegis-m2-local",docker_endpoint=self.config["docker_endpoint"])
        if self.data["identity"]:
            for k,v in identity.items():c.require(v == self.data["identity"][k],"cluster connection identity changed")
        return identity

    def kube_argv(self,*args):
        return [self.tools["kubectl"],"--kubeconfig",self.config["kubeconfig"],"--context",self.config["context"],"--request-timeout=5s",*args]

    def kube(self,op,*args,stdin=None,owner=True):
        allowed = {'api-ready':('get','--raw=/readyz'), 'owner-create':('create','-f','-','-o','json'),
                   'owner-verify':('get','namespace','m2-owner-'+self.config['run_id'],'-o','json')}
        node_args = ('get','node',self.config['cluster_name']+'-control-plane','-o','json')
        allowed.update({name:node_args for name in ('node-ready','stable-identity','failure-diagnostics')})
        c.require(op in allowed and args == allowed[op], 'unsupported Kubernetes operation')
        states={'api-ready':{'CREATED'},'owner-create':{'CREATED'},'owner-verify':{'CREATED'},'node-ready':{'OWNERSHIP_VERIFIED'},'stable-identity':{'TESTING'},'failure-diagnostics':{'FAILED','BLOCKED'}}
        c.require(self.data['state'] in states[op], 'Kubernetes lifecycle state mismatch')
        if op == 'owner-create':
            c.require(json.loads(stdin) == dict(apiVersion='v1',kind='Namespace',metadata=dict(name='m2-owner-'+self.config['run_id'],labels={OWNER:self.config['run_id']})), 'unsafe namespace input')
        else:
            c.require(stdin is None, 'unexpected Kubernetes input')
        self.binding()
        c.require(self.owned_node() is not None,"owned node missing")
        identity = self.kubeconfig_identity()
        uid = json.loads(self.invoke("kube-system-identity",self.kube_argv('get','namespace','kube-system','-o','json'),sampled=False))["metadata"]["uid"]
        identity["kube_system_uid"] = uid
        if self.data["identity"]:
            marker = dict(run_id=self.config["run_id"],marker=self.config["ownership_marker"],cluster_name=self.config["cluster_name"],state="CREATED",identity=self.data["identity"])
            c.validate_ownership(self.config,marker,identity,{"CREATED"})
        else:
            marker = dict(run_id=self.config['run_id'],marker=self.config['ownership_marker'],cluster_name=self.config['cluster_name'],state='CREATED',identity=identity)
            c.validate_ownership(self.config,marker,identity,{'CREATED'})
            self.data["identity"] = identity
            self.save()
        if owner:
            namespace = json.loads(self.invoke("owner-identity",self.kube_argv('get','namespace','m2-owner-'+self.config["run_id"],'-o','json'),sampled=False))
            c.require(namespace["metadata"]["uid"] == self.data["owner_uid"] and namespace["metadata"]["labels"].get(OWNER) == self.config["run_id"], "ownership namespace mismatch")
        return self.invoke(op,self.kube_argv(*args),stdin=stdin)

    def ready_api(self, inject_failure=False):
        deadline = time.monotonic()+180
        while True:
            try:
                c.require(self.kube('api-ready','get','--raw=/readyz',owner=False).strip() == b'ok',"API not ready")
                if inject_failure:
                    raise InjectedReadinessFailure('injected API readiness rejection after successful probe')
                return
            except InjectedReadinessFailure:
                raise
            except CommandFailure:
                c.require(time.monotonic()<deadline,"API readiness deadline")
                if self.tick:self.tick()
                time.sleep(1)

    def establish_owner(self):
        manifest = dict(apiVersion="v1",kind="Namespace",metadata=dict(name='m2-owner-'+self.config["run_id"],labels={OWNER:self.config["run_id"]}))
        obj = json.loads(self.kube('owner-create','create','-f','-','-o','json',stdin=json.dumps(manifest).encode(),owner=False))
        c.require(obj["metadata"]["labels"].get(OWNER) == self.config["run_id"],"ownership marker not installed")
        self.data["owner_uid"] = obj["metadata"]["uid"]
        self.save()
        self.kube('owner-verify','get','namespace','m2-owner-'+self.config["run_id"],'-o','json')

    def ready_node(self):
        deadline = time.monotonic()+300
        while True:
            obj = json.loads(self.kube('node-ready','get','node',self.config["cluster_name"]+'-control-plane','-o','json'))
            c.require(obj['metadata']['labels'].get(OWNER) == self.config["run_id"],"Kubernetes node ownership mismatch")
            c.require(not any(x['type'] in {'MemoryPressure','DiskPressure','PIDPressure'} and x['status']=='True' for x in obj['status']['conditions']), 'node resource pressure')
            uid = obj['metadata']['uid']
            c.require(self.data['node_uid'] in {None,uid},"Kubernetes node replacement")
            self.data['node_uid'] = uid
            self.save()
            if any(x['type']=='Ready' and x['status']=='True' for x in obj['status']['conditions']):return
            c.require(time.monotonic()<deadline,"node readiness deadline")
            if self.tick:self.tick()
            time.sleep(1)

    def stable_node(self):
        obj = json.loads(self.kube('stable-identity','get','node',self.config['cluster_name']+'-control-plane','-o','json'))
        c.require(obj['metadata']['uid'] == self.data['node_uid'] and obj['metadata']['labels'].get(OWNER) == self.config['run_id'], 'stable node identity mismatch')
        c.require(any(x['type']=='Ready' and x['status']=='True' for x in obj['status']['conditions']), 'node lost readiness')

    def diagnostics(self):
        if not self.data['identity']:
            return dict(available=False, reason='identity_not_established')
        try:
            obj = json.loads(self.kube('failure-diagnostics','get','node',self.config['cluster_name']+'-control-plane','-o','json',owner=self.data['owner_uid'] is not None))
            return dict(available=True,node_uid=obj['metadata']['uid'],conditions=[dict(type=x['type'],status=x['status']) for x in obj['status']['conditions'] if x['type'] in {'Ready','MemoryPressure','DiskPressure','PIDPressure'}])
        except Exception:
            return dict(available=False, reason='owned_diagnostics_unavailable')

    def cleanup(self):
        """Destructive: remove only independently verified run-owned Docker IDs."""
        start = utc()
        self.cleanup_deadline = time.monotonic()+180
        self.executor.interrupted = False
        self.tick = None
        result = dict(started_at=start,finished_at=None,attempted=True,verified_absent=False,node_absent=False,
                      api_listener_closed=False,scratch_removed=False,daemon_reachable=False,residual_resources=[])
        try:
            c.require(self.data['state']=='CLEANUP', 'cleanup lifecycle state')
            self.binding()
            result['daemon_reachable'] = True
            if self.data["provision"]:
                node = self.owned_node()
                if node:
                    self.docker('owned-node-remove','rm','--force','--volumes',node['id'],timeout=60)
                c.require(not self.nodes(),"owned node remains")
                for volume in self.data['provision']['volumes']:
                    raw = self.docker('owned-volume-absence','volume','ls','--filter','name=^'+volume+'$','--format','{{.Name}}')
                    c.require(not raw.strip(),"owned volume remains")
                result['node_absent'] = True
            else:
                c.require(not self.nodes(),"unproven cluster collision")
                result['node_absent'] = True
            network = self.data.get('network')
            if not network and (self.data.get('provision') or {}).get('network_pre_absent'):
                raw = self.docker('partial-network-discovery','network','ls','--filter','name=^'+self.config['cluster_name']+'$','--no-trunc','--format','{{.ID}}')
                ids = raw.decode().split()
                c.require(len(ids) <= 1, 'ambiguous partial network')
                network = ids[0] if ids else None
            if network:
                raw = self.docker('owned-network-discovery','network','ls','--filter','id='+network,'--no-trunc','--format','{{.ID}}')
                if raw.strip():
                    obj = json.loads(self.docker('owned-network-identity','network','inspect',network,'--format','{"id":{{json .Id}},"labels":{{json .Labels}},"containers":{{json .Containers}},"created":{{json .Created}},"name":{{json .Name}}}'))
                    c.require(obj['id']==network and obj['name']==self.config['cluster_name'] and obj['labels'].get(OWNER)==self.config['run_id'] and not obj['containers'] and datetime.fromisoformat(obj['created'].replace('Z','+00:00')) >= c.timestamp(self.data['provision']['started_at']),"network ownership/residual mismatch")
                    self.docker('owned-network-remove','network','rm',network)
                c.require(not self.docker('owned-network-absence','network','ls','--filter','id='+network,'--format','{{.ID}}').strip(),"owned network remains")
            identity = self.data['identity']
            proof = self.data.get('provision') or {}
            known = identity is not None or proof.get('api_port_observed') is True or proof.get('creation_attempted') is False or not proof
            c.require(known, 'partial API listener identity unverified')
            port = int(identity['api_endpoint'].rsplit(':',1)[1]) if identity else proof.get('api_port')
            if port is not None:
                with socket.socket() as sock:
                    sock.settimeout(1)
                    c.require(sock.connect_ex(('127.0.0.1',port)) != 0,"API listener remains")
            result['api_listener_closed'] = True
            self.paths()
            # Only this private run directory; symlinks are never followed by rmtree.
            if self.run.exists():
                shutil.rmtree(self.run)
            result['scratch_removed'] = not self.run.exists()
            result['verified_absent'] = all(result[k] for k in ('daemon_reachable','node_absent','api_listener_closed','scratch_removed'))
        except Exception:
            result['residual_resources'] = ['owned-resources-unverified']
        finally:
            result['finished_at'] = utc()
            result['outcome'] = 'PASS' if result['verified_absent'] else 'UNVERIFIED'
            self.data['cleanup'] = result
            self.save()
            self.cleanup_deadline = None
        return result


class Lifecycle:
    def __init__(self, backend, lock, experiment="nominal", synthetic=False, interrupt=os.kill):
        c.require(experiment in EXPERIMENTS,"unknown failure injection")
        self.b, self.lock, self.experiment = backend, lock, experiment
        self.synthetic, self.interrupt = synthetic, interrupt
        self.sampler = Sampler(lambda: backend.probe(),backend.config['resources'])
        self.failure = None
        self.failure_detail = None
        self.signal_seen = False
        self.start = None

    def signals(self):
        previous = {s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM)}
        for s in previous:signal.signal(s,self.b.executor.signal)
        return previous

    def execute(self):
        self.start = utc()
        self.candidate = candidate_fingerprint()
        c.require(self.candidate['baseline_commit'] == self.b.config['candidate_commit'] and self.candidate['baseline_tree'] == self.b.config['candidate_tree'] and self.candidate['baseline_commit'] == self.b.config['harness_revision'], 'candidate baseline mismatch')
        self.b.initialize()
        previous = self.signals()
        self.b.tick = self.sampler.tick
        try:
            self.b.transition('PREFLIGHT')
            self.sampler.take('pre-acquisition')
            self.b.admit(self.lock)
            self.b.transition('ADMITTED')
            self.b.acquire(self.lock)
            self.sampler.take('post-image')
            self.b.admit(self.lock)
            self.sampler.take('pre-creation')
            self.b.transition('PROVISIONING')
            self.b.provision(self.lock)
            self.b.transition('CREATED')
            if self.experiment == 'interruption':
                self.interrupt(os.getpid(),signal.SIGTERM)
                raise CommandFailure('controlled signal not observed')
            self.b.ready_api(inject_failure=self.experiment == 'readiness-failure')
            self.sampler.take('api-ready')
            self.b.establish_owner()
            self.b.transition('OWNERSHIP_VERIFIED')
            self.b.after_owner()
            self.b.ready_node()
            self.sampler.take('node-ready')
            self.b.startup_deadline = None
            self.b.transition('READY')
            self.b.transition('TESTING')
            self.b.stable_node()
            self.b.in_testing()
        except (Exception,KeyboardInterrupt) as exc:
            frames = traceback.extract_tb(exc.__traceback__)
            owned = [f for f in frames if Path(f.filename).is_relative_to(c.ROOT) and
                     Path(f.filename).name not in {'contracts.py','runtime.py'}]
            site = owned[-1] if owned else None
            category = type(exc).__name__
            safe_message = (str(exc) if isinstance(exc,CommandFailure) or
                            (isinstance(exc,c.Invalid) and site and
                             Path(site.filename).name=='m23.py' and len(str(exc))<=160)
                            else 'details_redacted')
            records=self.b.executor.records
            last_command=(next((r for r in reversed(records) if r['exit_code'] not in (0,None) and
                                r['operation'].startswith('m23-')),None) or
                          (records[-1] if records else None))
            self.failure_detail = dict(category=category if category in {'Invalid','CommandFailure','InjectedReadinessFailure','Interrupted','KeyError','TypeError','ValueError','OSError','AssertionError'} else 'UnexpectedError',
                                       operation=last_command['operation'] if last_command else 'pre-execution',
                                       source=f"{Path(site.filename).relative_to(c.ROOT.parent)}:{site.lineno}" if site else 'external',
                                       message=safe_message,exit_code=last_command['exit_code'] if last_command else None)
            if self.experiment == 'readiness-failure' and isinstance(exc,InjectedReadinessFailure):
                self.failure = 'injected_readiness_failure'
            if self.experiment == 'interruption' and isinstance(exc,Interrupted) and self.b.executor.interrupted:
                self.signal_seen = True
                self.failure = 'injected_interruption'
            self.failure = self.failure or ('admission_blocked' if self.b.data['state']=='PREFLIGHT' else 'lifecycle_failure')
            self.b.data['failure'] = self.failure
            self.b.transition('BLOCKED' if self.failure == 'admission_blocked' else 'FAILED')
        finally:
            # Ignore further graceful signals only during bounded recovery; SIGKILL remains uncontainable.
            for s in previous:signal.signal(s,signal.SIG_IGN)
            self.b.tick = None
            self.b.startup_deadline = None
            self.b.cleanup_deadline = time.monotonic()+120
            self.b.executor.interrupted = False
            self.b.data['diagnostics'] = self.b.diagnostics() if self.failure else dict(available=False,reason='not_required')
            try:
                self.sampler.take('pre-cleanup',enforce=False)
            except Exception:
                self.failure = self.failure or 'resource_sample_missing'
            self.b.transition('CLEANUP')
            cleanup = self.b.cleanup()
            self.b.transition('CLEANED' if cleanup['verified_absent'] else 'CLEANUP_UNVERIFIED')
            if cleanup['verified_absent']:
                try:self.sampler.take('post-cleanup',enforce=False)
                except Exception:self.failure = self.failure or 'resource_sample_missing'
            for s,handler in previous.items():signal.signal(s,handler)
        return self.finish()

    def finish(self):
        b, config = self.b, self.b.config
        cleanup = b.data['cleanup']
        candidate_end = candidate_fingerprint()
        if candidate_end != self.candidate:
            self.failure = 'candidate_changed_during_run'
        nominal = self.failure is None and cleanup['verified_absent'] and b.data['identity'] is not None
        expected_failure = {'readiness-failure':'injected_readiness_failure','interruption':'injected_interruption'}.get(self.experiment)
        recovered = expected_failure is not None and self.failure == expected_failure and cleanup['verified_absent']
        events = dict(transitions=b.data['transitions'],commands=b.executor.records,samples=self.sampler.samples,
                      resource_summary=self.sampler.summary() if self.sampler.samples else None,
                      failure=self.failure, failure_detail=self.failure_detail, experiment=self.experiment, cleanup=cleanup,diagnostics=b.data.get('diagnostics'),
                      dependencies=b.data['dependencies'])
        write_private(b.evidence/'observations.json',events)
        raw = (b.evidence/'observations.json').read_bytes()
        artifact = dict(path='observations.json',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),sanitized=True)
        end = utc()
        tests = []
        transitions = {t['state']:t for t in b.data['transitions']}
        admissions = b.data.get('admissions',[])
        for id,passed,expected in [('LIFE-01',bool(admissions),'fresh admission and isolation'),
                                   ('LIFE-02',nominal,'owned API and node ready'),
                                   ('CLEAN-01',cleanup['verified_absent'],'owned resources absent')]:
            if id == 'LIFE-01':
                started = admissions[0]['observed_at'] if admissions else transitions['PREFLIGHT']['observed_at']
                final = transitions.get('ADMITTED') or transitions.get('BLOCKED') or transitions.get('FAILED')
                elapsed = max(0,final['elapsed_ms']-b.data.get('first_admission_elapsed_ms',transitions['PREFLIGHT']['elapsed_ms']))
            elif id == 'LIFE-02':
                started = transitions.get('PROVISIONING',{}).get('observed_at')
                final = transitions.get('TESTING') or transitions.get('FAILED') or transitions.get('BLOCKED')
                elapsed = max(0,final['elapsed_ms']-transitions.get('PROVISIONING',final)['elapsed_ms'])
            else:
                started = cleanup['started_at']
                final = transitions.get('CLEANED') or transitions['CLEANUP_UNVERIFIED']
                elapsed = max(0,final['elapsed_ms']-transitions['CLEANUP']['elapsed_ms'])
            tests.append(dict(test_id=id,expected_result=expected,actual_result=(expected if passed else 'not established') if started else None,outcome=('PASS' if passed else 'FAIL') if started else 'NOT_RUN',
                              started_at=started,finished_at=final['observed_at'] if started else None,duration_ms=elapsed if started else None,assertions=[dict(expected="true",observed="true" if passed else "false",passed=passed)] if started else [],output_refs=['observations.json'] if started else []))
        projected = []
        state_times = {t['state']:t['observed_at'] for t in b.data['transitions']}
        for name,source in [('CONFIGURED','PREFLIGHT'),('CREATED','CREATED'),('READY','READY'),('TEARDOWN_REQUESTED','CLEANUP'),('DELETED','CLEANED')]:
            if source in state_times:
                projected.append(dict(state=name,observed_at=state_times[source],output_refs=['observations.json']))
        samples = []
        if self.sampler.samples:
            selected = [self.sampler.samples[0],max(self.sampler.samples,key=lambda s:s['incremental_memory_bytes']),self.sampler.samples[-1]]
            # The peak summary timestamp is a real observation; all raw samples retain actual chronology.
            for phase,s in zip(['start','peak','end'],selected):
                samples.append(dict(phase=phase,observed_at=s['observed_at'],incremental_memory_bytes=s['incremental_memory_bytes'],incremental_disk_bytes=s['incremental_disk_bytes'],available_memory_bytes=s['available_memory_bytes'],available_disk_bytes=min(s['scratch_available_bytes'],s['docker_available_disk_bytes']),method='native MemAvailable and independent statvfs deltas; sampled peak only',output_refs=['observations.json'],cpu_time_ms=s["cpu_time_ms"],sample_interval_ms=5000,filesystem_id_sha256=s['scratch_backing_sha256']))
        admissions = b.data.get('admissions',[])
        execution = dict(signal_observed=self.signal_seen,candidate=self.candidate,candidate_end_sha256=candidate_end['candidate_sha256'],image_preexisting=b.data['image_preexisting'],experiment=self.experiment,expected_failure=expected_failure,
                         observed_failure=self.failure,failure_detail=self.failure_detail,expected_recovery_verified=recovered,
                         dependencies=b.data['dependencies'],transitions=b.data['transitions'],commands=b.executor.records,
                         samples=self.sampler.samples,local_process_result='success' if nominal else 'failure',
                         runtime_qualification='NOT_RUN' if self.synthetic else 'EXECUTED', synthetic=self.synthetic)
        evidence = dict(schema_version='aegis.integration.lifecycle/v1',record_kind='fixture' if self.synthetic else 'runtime',
                        candidate_commit=config['candidate_commit'],candidate_tree=config['candidate_tree'],harness_revision=config['harness_revision'],
                        run_id=config['run_id'],attempt=config.get('hosted_attempt',1),environment=dict(os='linux',architecture='amd64',kernel=os.uname().release,runner_image=('ubuntu-24.04 ImageVersion='+os.environ.get('ImageVersion','unknown')) if config.get('hosted_runtime') else 'reviewed-local-host',docker_version=b.data.get('docker_version','UNVERIFIED')),
                        lock_sha256=config['lock_sha256'],test_matrix_version='aegis.integration.lifecycle.matrix/v1',outcome='PASS' if nominal and not self.synthetic else 'FAIL' if self.failure else 'UNVERIFIED',
                        tests=tests,artifacts=[artifact],resource_observations=admissions[:1],
                        cleanup=dict(outcome=cleanup['outcome'],attempted=True,verified_absent=cleanup['verified_absent'],observations=['observations.json'],run_id=config['run_id'],cluster_name=config['cluster_name'],started_at=cleanup['started_at'],finished_at=cleanup['finished_at'],deadline_seconds=180,residual_resources=cleanup['residual_resources'],daemon_reachable=cleanup['daemon_reachable'],node_absent=cleanup['node_absent'],api_listener_closed=cleanup['api_listener_closed'],scratch_removed=cleanup['scratch_removed']),
                        configuration_sha256=c.fingerprint(config),cluster_config_sha256=c.fingerprint(b.cluster_configuration(next(e for e in self.lock['dependencies'] if e['name']=='node'))),cluster_identity=b.data['identity'],workflow_result='UNVERIFIED',profile='M2.2',started_at=self.start,finished_at=end,reason_code=self.failure or 'local_lifecycle_complete',lifecycle_transitions=projected,resource_samples=samples,execution=execution)
        write_private(b.evidence/'incomplete.json',dict(evidence,outcome='UNVERIFIED'))
        try:
            validate_execution_evidence(evidence,b.evidence,config)
            write_private(b.evidence/'run.json',evidence)
            bundle(b.evidence,config['resources']['max_evidence_bytes'])
        except Exception as exc:
            (b.evidence/'run.json').unlink(missing_ok=True)
            frames=[f for f in traceback.extract_tb(exc.__traceback__) if Path(f.filename).is_relative_to(c.ROOT)]
            site=frames[-1] if frames else None
            detail=dict(category=type(exc).__name__ if type(exc).__name__ in {'Invalid','OSError','ValueError','TypeError','KeyError'} else 'UnexpectedError',
                        operation='evidence-finalization',source=f"{Path(site.filename).relative_to(c.ROOT.parent)}:{site.lineno}" if site else 'external')
            write_private(b.evidence/'finalization-error.json',detail)
            raise c.Invalid('evidence finalization failed') from None
        return evidence


def validate_execution_fields(evidence,config):
    """The collector entrypoint requires execution records beyond the legacy contract."""
    c.require('execution' in evidence,'execution evidence missing')
    c.validate_schema(evidence['execution'],c.load_json(c.ROOT/'contracts/lifecycle-evidence-v1.schema.json')['properties']['execution'])
    x = evidence['execution']
    c.require(x['synthetic'] == (evidence['record_kind']=='fixture'),'fixture label mismatch')
    c.require(x['runtime_qualification'] == ('NOT_RUN' if x['synthetic'] else 'EXECUTED'),'runtime label mismatch')
    c.require(x['candidate']['baseline_commit'] == config['candidate_commit'] and x['candidate']['baseline_tree'] == config['candidate_tree'] and x['candidate']['baseline_commit'] == config['harness_revision'], 'candidate baseline mismatch')
    last = None
    elapsed = -1
    for transition in x['transitions']:
        c.require(transition['state'] in STATES.get(last,set()),'execution state sequence')
        c.require(transition['elapsed_ms'] >= elapsed, 'transition elapsed time reversal')
        elapsed = transition['elapsed_ms']
        c.timestamp(transition['observed_at']);last = transition['state']
    c.require(x['transitions'] and last in {'CLEANED','CLEANUP_UNVERIFIED'},'execution final state missing')
    if evidence['outcome']=='PASS':
        c.require(x['candidate_end_sha256'] == x['candidate']['candidate_sha256'], 'candidate changed during execution')
        c.require(not x['synthetic'] and x['experiment']=='nominal' and x['observed_failure'] is None and x['local_process_result']=='success','false execution PASS')
        c.require(last=='CLEANED' and {'kind','kubectl','node'} == {d['name'] for d in x['dependencies'] if d['verified']},'missing verified dependencies')
        c.require({'pre-acquisition','post-image','pre-creation','api-ready','node-ready','pre-cleanup','post-cleanup'} <= {s['phase'] for s in x['samples']},'missing resource phases')
        entries = {d['name']:d for d in c.load_json(c.ROOT/'locks/dependencies-v1.json')['dependencies']}
        c.require(len(x['dependencies']) == 3, 'duplicate execution dependencies')
        for dependency in x['dependencies']:
            entry = entries[dependency['name']]
            c.require(dependency['version'] == entry['version'] and dependency['digest'] == entry['digest'], 'execution dependency identity mismatch')
        failures = [r for r in x['commands'] if r['exit_code'] != 0]
        c.require(not failures or (x['image_preexisting'] is False and len(failures)==1 and failures[0]['operation']=='image-identity' and failures[0]['exit_code']==1), 'unexpected command exit')
        c.require({'kind-create','api-ready','owner-create','node-ready','stable-identity','owned-node-remove','owned-network-remove'} <= {r['operation'] for r in x['commands']}, 'required commands missing')
        c.require(x['commands'] and not any(r['timed_out'] or r['truncated'] or r['interrupted'] for r in x['commands']),'incomplete commands')
    for record in x['commands']:
        a,b = c.timestamp(record['started_at']),c.timestamp(record['finished_at'])
        c.require(a <= b and record['duration_ms'] <= (b-a).total_seconds()*1000+1000, 'command chronology')
    if x['expected_recovery_verified']:
        c.require('CREATED' in {t['state'] for t in x['transitions']} and {'kind-create','owned-node-remove','owned-network-remove'} <= {r['operation'] for r in x['commands'] if r['exit_code']==0}, 'recovery lacks observed creation/cleanup')
        if x['experiment']=='readiness-failure':
            c.require(any(r['operation']=='api-ready' and r['exit_code']==0 for r in x['commands']), 'readiness injection lacks successful API probe')
        c.require(x['experiment'] != 'interruption' or x['signal_observed'], 'signal not observed')
        c.require(x['experiment'] in {'readiness-failure','interruption'} and x['observed_failure']==x['expected_failure'] and last=='CLEANED' and evidence['cleanup']['verified_absent'],'false expected recovery')


def validate_execution_evidence(evidence,directory,config):
    c.require('execution' in evidence, 'execution evidence missing')
    return c.validate_evidence(evidence,config['artifacts'],config,profile='M2.2',retained_directory=directory)


def bundle(directory,maximum,run_bytes=None):
    directory = Path(directory)
    manifest=[]
    with tarfile.open(directory/'evidence.tar.gz','w:gz') as archive:
        for name in ('observations.json','run.json'):
            data=run_bytes if name=='run.json' and run_bytes is not None else read_private(directory/name)
            manifest.append(dict(path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
            entry=tarfile.TarInfo(name);entry.size=len(data);entry.mode=0o600
            archive.addfile(entry,io.BytesIO(data))
    target=directory/'evidence.tar.gz';target.chmod(0o600)
    c.require(target.stat().st_size <= maximum,'compressed evidence limit')
    write_private(directory/'artifacts.json',manifest)
    write_private(directory/'artifact-receipt.json',dict(index_sha256=hashlib.sha256((directory/'artifacts.json').read_bytes()).hexdigest(),archive_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),archive_bytes=target.stat().st_size,upload_status='NOT_RUN'))


def reserve_creation(root,run_id,ledger='.m2-2b-creations.json'):
    c.require(ledger in {'.m2-2b-creations.json','.m2-3-creations.json',
                         '.m2-3-campaign-20261203.json','.m2-3-recovery-20261203.json'}, 'unknown creation ledger')
    path=Path(root)/ledger
    value=json.loads(read_private(path)) if path.exists() else dict(schema_version='aegis.lifecycle.attempts/v1',run_ids=[])
    c.require(set(value)=={'schema_version','run_ids'} and value['schema_version']=='aegis.lifecycle.attempts/v1', 'invalid creation ledger')
    c.require(type(value['run_ids']) is list and all(re.fullmatch('[0-9a-f]{32}',v) for v in value['run_ids']), 'invalid run ledger')
    limit=2 if ledger=='.m2-3-recovery-20261203.json' else 3
    c.require(run_id not in value['run_ids'] and len(value['run_ids']) < limit, 'creation attempt limit')
    value['run_ids'].append(run_id)
    write_private(path,value)


def recover(backend):
    backend.initialize(resume=True)
    state=backend.data['state']
    if state is None:
        backend.transition('PREFLIGHT');state='PREFLIGHT'
    if state not in {'FAILED','BLOCKED','CLEANED','CLEANUP_UNVERIFIED','CLEANUP'}:
        backend.transition('FAILED')
    if backend.data['state'] != 'CLEANUP':backend.transition('CLEANUP')
    result=backend.cleanup()
    backend.transition('CLEANED' if result['verified_absent'] else 'CLEANUP_UNVERIFIED')
    return result


@contextmanager
def exclusive(root):
    path = Path(root)/'.lifecycle.lock'
    fd = os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        c.require(os.fstat(fd).st_uid==os.getuid() and os.fstat(fd).st_mode&0o777==0o600,'unsafe lifecycle lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Reviewed local lifecycle; no runtime operation without explicit authorization')
    parser.add_argument('operation',choices=['run','cleanup','validate'])
    parser.add_argument('--config',required=True)
    parser.add_argument('--root',required=True)
    parser.add_argument('--record',required=True)
    parser.add_argument('--experiment',choices=sorted(EXPERIMENTS),default='nominal')
    parser.add_argument('--authorize-runtime',action='store_true')
    args = parser.parse_args(argv)
    config = json.loads(read_private(args.config))
    c.validate_config(config,args.root)
    if args.operation=='validate':
        evidence = json.loads(read_private(Path(args.record).parent/'run.json'))
        passed = validate_execution_evidence(evidence,Path(args.record).parent,config)
        recovered = evidence['execution']['expected_recovery_verified'] and evidence['record_kind']=='runtime'
        return 0 if passed or recovered else 1
    c.require(args.authorize_runtime,'explicit runtime authorization required')
    import subprocess
    common=Path(subprocess.check_output(['git','-C',str(c.ROOT.parent),'rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip())
    c.require(Path(args.record) == common/'m2-2b-runtime-evidence'/config['run_id']/'private.json', 'runtime journal must stay in private shared metadata')
    with exclusive(args.root):
        backend = Backend(config,args.root,args.record)
        if args.operation=='cleanup':
            result = recover(backend)
            return 0 if result['verified_absent'] else 3
        evidence = Lifecycle(backend,c.load_json(c.ROOT/'locks/dependencies-v1.json'),args.experiment).execute()
        return 0 if evidence['outcome']=='PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
