"""Trusted-main preparation and cleanup for the M2.8 hosted runtime workflow."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tarfile
import urllib.request
from uuid import uuid4

from integration.harness import contracts as c, evidence, lifecycle as l
from integration.harness.runtime import daemon_budget, filesystem, private_dir, read_private, utc, write_private


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout.strip()


def fetch(entry, target, maximum):
    with urllib.request.urlopen(entry['source'], timeout=30) as response:
        c.require(response.geturl().startswith(('https://get.helm.sh/', 'https://kyverno.github.io/')),
                  'unapproved dependency redirect')
        data = response.read(maximum + 1)
    c.require(len(data) <= maximum and 'sha256:'+hashlib.sha256(data).hexdigest() == entry['digest'],
              'hosted dependency checksum mismatch')
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
    return data


def prepare(args):
    c.require(os.environ.get('GITHUB_ACTIONS') == 'true' and
              os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch' and
              os.environ.get('GITHUB_REF') == 'refs/heads/main' and
              re.fullmatch(r'[A-Za-z0-9._-]{1,60}', os.environ.get('ImageVersion','')) and
              not os.environ.get('DOCKER_HOST') and not os.environ.get('DOCKER_CONTEXT'),
              'untrusted hosted invocation')
    sha = os.environ['GITHUB_SHA']
    c.require(re.fullmatch(c.SHA, sha) and args.candidate_sha == sha and
              c.inspect_checkout(c.ROOT.parent) == c.inspect_checkout(args.candidate) ==
              dict(commit=sha, tree=command('git', '-C', str(c.ROOT.parent), 'rev-parse', 'HEAD^{tree}'), clean=True),
              'trusted harness/candidate checkout mismatch')
    for checkout in (c.ROOT.parent, args.candidate):
        remote = command('git', '-C', str(checkout), 'remote', 'get-url', 'origin')
        c.require(remote in {c.REPOSITORY, c.REPOSITORY+'.git'}, 'candidate repository mismatch')
    c.require(command('git', '-C', str(args.candidate), 'cat-file', '-t', sha) == 'commit',
              'candidate commit unavailable')
    lock = c.load_json(c.ROOT/'locks/dependencies-v1.json')
    c.admit_dependencies(lock, 'M2.5')
    entries = {entry['name']:entry for entry in lock['dependencies']}
    tool_dir = private_dir(args.root.parent/'aegis-runtime-tools')
    helm_archive = fetch(entries['helm'], tool_dir/'helm.tgz', 30_000_000)
    chart = tool_dir/'kyverno.tgz'
    fetch(entries['kyverno-chart'], chart, 30_000_000)
    with tarfile.open(fileobj=io.BytesIO(helm_archive), mode='r:gz') as archive:
        member = archive.getmember('linux-amd64/helm')
        c.require(member.isfile() and member.size < 100_000_000, 'unsafe Helm binary')
        helm_bytes = archive.extractfile(member).read()
    c.require(helm_bytes[:5] == b'\x7fELF\x02', 'Helm executable identity invalid')
    helm = tool_dir/'helm'
    fd = os.open(helm, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    with os.fdopen(fd, 'wb') as output:
        output.write(helm_bytes)
    c.require(command(str(helm), 'version', '--short').startswith('v'+entries['helm']['version']+'+'),
              'locked Helm version mismatch')
    rendered = subprocess.run([str(helm), 'template', 'kyverno', str(chart), '--namespace', 'kyverno',
                               '--include-crds', '--skip-tests', '--no-hooks', '-f',
                               str(c.ROOT/'composition/kyverno-values.yaml')],
                              check=True, capture_output=True, timeout=30).stdout
    receipt = c.load_json(c.ROOT/'locks/receipts/m25/kyverno-render.json')
    c.require(len(rendered) <= 8 * 1024**2 and
              hashlib.sha256(rendered).hexdigest() == receipt['render_sha256'] and
              receipt['helm_archive_digest'] == entries['helm']['digest'] and
              set(receipt['helm_flags']) == {'--include-crds', '--skip-tests', '--no-hooks'},
              'locked Kyverno render mismatch')
    docker = json.loads(command('/usr/bin/docker', 'info', '--format',
                                '{"id":{{json .ID}},"cpus":{{json .NCPU}},"memory":{{json .MemTotal}},"root":{{json .DockerRootDir}},"os":{{json .OSType}},"arch":{{json .Architecture}},"version":{{json .ServerVersion}}}'))
    c.require(docker['os'] == 'linux' and docker['arch'] == 'x86_64', 'unsupported Docker daemon')
    flags = ['--platform','linux/amd64'] if l.supports_platform_image_inspect(docker['version']) else []
    probe = subprocess.run(['/usr/bin/docker','image','inspect',*flags,'sha256:'+'0'*64,
                            '--format','{{.Id}}'], capture_output=True, timeout=10)
    c.require(probe.returncode == 1 and b'No such image' in probe.stdout+probe.stderr,
              'Docker image inspection mode incompatible')
    root = private_dir(args.root)
    run_id = uuid4().hex
    config = l.config_for(root, run_id, hashlib.sha256(docker['id'].encode()).hexdigest(), m25=True)
    config['m26_network_profile'] = 'cilium-ingress-v1'
    config['hosted_runtime'] = 'reviewed-main-v1'
    config['hosted_run_id'] = os.environ['GITHUB_RUN_ID']
    config['hosted_attempt'] = int(os.environ['GITHUB_RUN_ATTEMPT'])
    c.validate_config(config, root)
    mem = {key:int(value.split()[0])*1024 for key,value in
           (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
           if key in {'MemTotal','MemAvailable'}}
    c.require(docker['memory'] == mem['MemTotal'], 'non-native Docker memory')
    scratch, storage = filesystem(root), filesystem(docker['root'])
    available, cpus = daemon_budget(mem['MemAvailable'], docker['cpus'])
    observation = dict(observed_at=utc(), measurement_scope='host-native',
                       logical_cpus=len(os.sched_getaffinity(0)), host_memory_bytes=mem['MemTotal'],
                       available_memory_bytes=mem['MemAvailable'], available_disk_bytes=scratch['available_bytes'],
                       docker_cpus=cpus, docker_memory_bytes=docker['memory'],
                       docker_available_memory_bytes=available, docker_available_disk_bytes=storage['available_bytes'],
                       docker_context=config['docker_context'], docker_endpoint=config['docker_endpoint'],
                       docker_daemon_id_sha256=config['docker_daemon_id_sha256'], docker_os='linux', docker_architecture='amd64')
    c.validate_resources(observation, config['resources'], datetime.now(timezone.utc), config)
    common = Path(command('git', 'rev-parse', '--path-format=absolute', '--git-common-dir'))
    evidence_root = private_dir(common/'m2-6-formal')
    directory = private_dir(evidence_root/run_id)
    record = directory/'private.json'
    write_private(directory/'input.json', config)
    write_private(evidence_root/'authorization.json',
                  dict(purpose='M2.8 hosted runtime qualification', max_clusters=5, lifetime_seconds=2100))
    write_private(evidence_root/'hosted-gate.json',
                  dict(authority='reviewed-main-workflow_dispatch', run_id=run_id,
                       github_run_id=config['hosted_run_id'],
                       github_attempt=config['hosted_attempt'], candidate=l.candidate_fingerprint()))
    c.require(not l.candidate_fingerprint()['uncommitted'], 'dirty trusted candidate')
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        for key,value in dict(run_id=run_id, record=record, config=directory/'input.json',
                              chart=chart, evidence=directory).items():
            output.write(f'{key}={value}\n')
    print(json.dumps(dict(preflight='PASS', run_id=run_id, candidate_commit=sha,
                          candidate_tree=config['candidate_tree'], lock_sha256=config['lock_sha256'],
                          runner_image=os.environ.get('ImageVersion','unknown'),
                          docker_version=docker['version'],
                          logical_cpus=observation['logical_cpus'],
                          available_memory_bytes=observation['available_memory_bytes'],
                          available_disk_bytes=min(observation['available_disk_bytes'],observation['docker_available_disk_bytes'])),
                     sort_keys=True))


def absence(args):
    directory = Path(args.record).parent
    config = json.loads(read_private(directory/'input.json'))
    run = config['run_id']
    c.require(run == args.run_id, 'absence run identity mismatch')
    daemon_id = command('/usr/bin/docker', 'info', '--format', '{{.ID}}')
    c.require(hashlib.sha256(daemon_id.encode()).hexdigest() == config['docker_daemon_id_sha256'],
              'absence Docker daemon changed')
    node_name = config['cluster_name']+'-control-plane'
    nodes = command('/usr/bin/docker', 'ps', '-a', '--format', '{{.Names}}').splitlines()
    networks = command('/usr/bin/docker', 'network', 'ls', '--format', '{{.Name}}').splitlines()
    journal = json.loads(read_private(args.record)) if Path(args.record).exists() else {}
    owned_volumes = set((journal.get('provision') or {}).get('volumes') or [])
    c.require(all(re.fullmatch(r'[0-9a-f]{64}', name) for name in owned_volumes),
              'unsafe owned volume identity')
    volumes = sorted(owned_volumes & set(command('/usr/bin/docker', 'volume', 'ls',
                                             '--format', '{{.Name}}').splitlines()))
    labeled = command('/usr/bin/docker', 'volume', 'ls', '--filter',
                      'label=aegis.integration/run-id='+run, '--format', '{{.Name}}').splitlines()
    volumes = sorted(set(volumes) | set(labeled))
    port = (journal.get('provision') or {}).get('api_port')
    with socket.socket() as connection:
        connection.settimeout(1)
        listener_closed = not port or connection.connect_ex(('127.0.0.1', port)) != 0
    absent = node_name not in nodes and config['cluster_name'] not in networks and not volumes and \
             not Path(config['run_dir']).exists() and listener_closed
    result = dict(run_id=run, observed_at=utc(), verified_absent=absent,
                  node_ids=[] if node_name not in nodes else [node_name],
                  network_ids=[] if config['cluster_name'] not in networks else [config['cluster_name']],
                  owned_volumes_remaining=volumes, api_listener_closed=listener_closed,
                  scratch_absent=not Path(config['run_dir']).exists())
    write_private(directory/'independent-absence.json', result)
    c.require(absent and journal.get('state') == 'CLEANED' and
              (journal.get('cleanup') or {}).get('verified_absent') is True,
              'hosted independent cleanup unverified')
    print(json.dumps(dict(run_id=run, verified_absent=True), sort_keys=True))


def publish(args):
    directory = Path(args.record).parent
    output = private_dir(args.output)
    archive = output/'sanitized-evidence.tar.gz'
    result = evidence.export(directory, archive)
    c.require(result['qualification'] == 'hosted-runtime-observation',
              'hosted evidence qualification label missing')
    evidence.verify_archive(archive)
    print(json.dumps(dict(outcome=result['outcome'], archive_bytes=archive.stat().st_size,
                          archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest()), sort_keys=True))


def status(args):
    directory = Path(args.record).parent
    output = private_dir(args.output)
    config = json.loads(read_private(directory/'input.json'))
    outcomes = {}
    for name in ('m25','m26'):
        path = directory/(name+'.json')
        outcomes[name] = json.loads(read_private(path)).get('outcome','UNVERIFIED') if path.exists() else 'NOT_RUN'
    absence_path = directory/'independent-absence.json'
    absent = json.loads(read_private(absence_path)).get('verified_absent') if absence_path.exists() else False
    execution_path = directory/'run.json'
    failure = None
    if execution_path.exists():
        execution = json.loads(read_private(execution_path))
        detail = execution.get('execution', {}).get('failure_detail')
        if detail:
            failure = {key: detail[key] for key in ('category','operation','source','exit_code')}
            c.require(re.fullmatch(r'[A-Za-z]+', failure['category']) and
                      re.fullmatch(r'[a-z0-9-]+', failure['operation']) and
                      re.fullmatch(r'integration/harness/[a-z0-9_]+\.py:[0-9]+|external', failure['source']) and
                      (failure['exit_code'] is None or type(failure['exit_code']) is int),
                      'unsafe hosted failure diagnostic')
    write_private(output/'status.json', dict(schema_version='aegis.integration.hosted-status/v1',
               run_id=config['run_id'], candidate_commit=config['candidate_commit'],
               candidate_tree=config['candidate_tree'], harness_revision=config['harness_revision'],
               outcomes=outcomes, independent_absence=absent, failure=failure))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('prepare','absence','publish','status'))
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--candidate-sha')
    parser.add_argument('--root', type=Path)
    parser.add_argument('--record', type=Path)
    parser.add_argument('--run-id')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    {'prepare':prepare,'absence':absence,'publish':publish,'status':status}[args.operation](args)
