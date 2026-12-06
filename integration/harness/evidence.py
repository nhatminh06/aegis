"""Offline validation and allowlisted export of a retained M2.6 qualification."""
import argparse
import hashlib
import gzip
import io
import json
import os
from pathlib import Path
import re
import tarfile

from integration.harness import contracts as c, lifecycle as l, m24, m25, m26
from integration.harness.runtime import private_dir, read_private

MAX_ARCHIVE = 20 * 1024**2
MAX_EXPANDED = 5 * 1024**2
FILES = ('summary.json', 'commands.json', 'artifacts.json', 'artifacts.sha256')
COMMAND_FIELDS = ('operation', 'started_at', 'finished_at', 'duration_ms',
                  'exit_code', 'timed_out', 'truncated', 'interrupted')
SUMMARY_FIELDS = {'schema_version', 'qualification', 'outcome', 'run_id',
                  'candidate_commit', 'candidate_tree', 'harness_revision',
                  'candidate_sha256', 'lock_sha256', 'cases', 'admission_pass',
                  'signature_pass', 'git_revisions', 'drift_correction_ms',
                  'rollback_recovery_ms', 'policy_realization_ms',
                  'connectivity_restoration_ms', 'isolation_restoration_ms',
                  'sampled_memory_peak_bytes', 'sampled_disk_peak_bytes',
                  'command_receipt_count', 'cleanup_verified', 'independent_absence'}
RUNNER_FIELDS = {'image_version', 'kernel', 'docker_version', 'logical_cpus',
                 'available_memory_bytes', 'available_disk_bytes'}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def read_fixed_tar(archive, names, compressed_limit, expanded_limit, member_limit):
    archive = Path(archive)
    c.safe_path(str(archive), archive.parent)
    c.require(archive.stat().st_size <= compressed_limit, 'archive overflow')
    try:
        with gzip.open(archive, 'rb') as stream:
            expanded = stream.read(expanded_limit + 1)
    except (EOFError, OSError) as exc:
        raise c.Invalid('malformed archive') from exc
    c.require(len(expanded) <= expanded_limit, 'archive expanded overflow')
    files = {}
    offset = 0
    for name in names:
        header = expanded[offset:offset+512]
        try:
            member = tarfile.TarInfo.frombuf(header, encoding='utf-8', errors='strict')
        except (tarfile.TarError, UnicodeError, ValueError) as exc:
            raise c.Invalid('unsafe archive member') from exc
        c.require(member is not None and member.name == name and member.isfile() and
                  member.size <= member_limit and member.name == Path(member.name).name and
                  not member.pax_headers and not member.linkname, 'unsafe archive member')
        expected = tarfile.TarInfo(name)
        expected.size, expected.mode = member.size, 0o600
        c.require(header == expected.tobuf(format=tarfile.USTAR_FORMAT), 'unsafe archive metadata')
        start, end = offset+512, offset+512+member.size
        c.require(end <= len(expanded), 'truncated archive member')
        files[name] = expanded[start:end]
        offset = start + ((member.size + 511)//512)*512
        c.require(not any(expanded[end:offset]), 'unsafe archive padding')
    c.require(len(expanded) >= offset+1024 and not any(expanded[offset:]),
              'unsafe archive trailing data')
    return files


def validate_private_bundle(directory, config):
    archive = directory/'evidence.tar.gz'
    files = read_fixed_tar(archive, ('observations.json', 'run.json'),
                           config['resources']['max_evidence_bytes'], 18 * 1024**2, 8 * 1024**2)
    manifest = json.loads(read_private(directory/'artifacts.json'))
    receipt = json.loads(read_private(directory/'artifact-receipt.json'))
    expected = [dict(path=name, bytes=len(files[name]), sha256=hashlib.sha256(files[name]).hexdigest())
                for name in ('observations.json', 'run.json')]
    c.require(manifest == expected and
              receipt == dict(index_sha256=hashlib.sha256(read_private(directory/'artifacts.json')).hexdigest(),
                              archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                              archive_bytes=archive.stat().st_size, upload_status='NOT_RUN') and
              all(files[name] == read_private(directory/name) for name in files),
              'private bundle integrity mismatch')


def validate_retained(directory):
    directory = Path(directory)
    config = json.loads(read_private(directory/'input.json'))
    run_bytes = read_private(directory/'run.json')
    run = json.loads(run_bytes)
    c.require(config['m26_network_profile'] == 'cilium-ingress-v1' and
              c.fingerprint(c.load_json(c.ROOT/'locks/dependencies-v1.json')) == config['lock_sha256'],
              'M2.6 dependency identity mismatch')
    c.admit_dependencies(c.load_json(c.ROOT/'locks/dependencies-v1.json'), 'M2.5')
    c.require(l.validate_execution_evidence(run, directory, config), 'lifecycle qualification invalid')
    validate_private_bundle(directory, config)
    commands = run['execution']['commands']
    flux = json.loads(read_private(directory/'flux-observations.json'))
    c.require(flux['run_id'] == config['run_id'] and flux['profile'] == 'M2.4' and
              flux['phase'] == 'formal', 'Flux observation identity mismatch')
    m24.validate_scenarios(flux, commands)
    admission = json.loads(read_private(directory/'m25-observations.json'))
    m25_result = json.loads(read_private(directory/'m25.json'))
    c.require(all(m25_result.get(k) == v for k, v in admission.items()) and
              m25_result['profile'] == 'M2.5' and m25_result['phase'] == 'formal' and
              m25_result['run_id'] == config['run_id'] and m25_result['outcome'] == 'PASS' and
              m25_result['cleanup_verified'] and m25_result['command_receipts_validated'] and
              m25_result['candidate'] == run['execution']['candidate'] and
              m25_result['base_run_sha256'] == hashlib.sha256(run_bytes).hexdigest() and
              admission['scenario_complete'] and set(admission['cases']) == set(m25.CASES) and
              all(case['outcome'] == 'PASS' and case['observations'] for case in admission['cases'].values()),
              'M2.5 admission evidence invalid')
    c.require({'network-ready', 'kyverno-ready', 'flux-baseline', 'regressions'} <= set(admission['checkpoints']) and
              all(row['passed'] is True and
                  m25.classify_response(row['exit_code'], row['response'], row.get('expected_policy'), row.get('expected_reason'))
                  for case in admission['cases'].values() for row in case['observations'] if 'passed' in row),
              'M2.5 denial attribution invalid')
    network = json.loads(read_private(directory/'m26-observations.json'))
    result = json.loads(read_private(directory/'m26.json'))
    c.require(result['profile'] == 'M2.6' and result['phase'] == 'formal' and
              result['run_id'] == config['run_id'] and result['outcome'] == result['m25_outcome'] == 'PASS' and
              result['cleanup_verified'] and result['command_receipts_validated'] and
              result['cases'] == network['cases'] and result['validation_error'] is None and
              network['run_id'] == config['run_id'] and network['phase'] == 'formal' and
              network['profile'] == 'M2.6',
              'M2.6 result identity/outcome invalid')
    m26.validate_network(network, commands)
    absence = json.loads(read_private(directory/'independent-absence.json'))
    c.require(absence['run_id'] == config['run_id'] and absence['verified_absent'] is True and
              absence['api_listener_closed'] is True and absence['scratch_absent'] is True and
              absence['node_ids'] == absence['network_ids'] == absence['owned_volumes_remaining'] == [],
              'independent absence unverified')
    return config, run, flux, network


def summary(directory):
    config, run, flux, network = validate_retained(directory)
    observed = network['observations']
    samples = run['execution']['samples']
    c.require(samples and all(type(s['incremental_memory_bytes']) is int and
              type(s['incremental_disk_bytes']) is int for s in samples), 'resource samples missing')
    result = dict(schema_version='aegis.integration.public-summary/v1',
                qualification='hosted-runtime-observation' if config.get('hosted_runtime') else 'historical-local-M2.6', outcome='PASS',
                run_id=config['run_id'], candidate_commit=config['candidate_commit'],
                candidate_tree=config['candidate_tree'], harness_revision=config['harness_revision'],
                candidate_sha256=run['execution']['candidate']['candidate_sha256'],
                lock_sha256=config['lock_sha256'],
                cases={k: network['cases'][k] for k in m26.CASES},
                admission_pass=11, signature_pass=9,
                git_revisions=[stage['expected_commit'] for stage in flux['stages']],
                drift_correction_ms=flux['drift']['latency_ms'],
                rollback_recovery_ms=flux['rollback_recovery_ms'],
                policy_realization_ms=observed['policy_realization_ms'],
                connectivity_restoration_ms=observed['connectivity_restoration_ms'],
                isolation_restoration_ms=observed['isolation_restoration_ms'],
                sampled_memory_peak_bytes=max(s['incremental_memory_bytes'] for s in samples),
                sampled_disk_peak_bytes=max(s['incremental_disk_bytes'] for s in samples),
                command_receipt_count=len(run['execution']['commands']), cleanup_verified=True,
                independent_absence=True)
    if config.get('hosted_runtime'):
        resource = run['resource_observations'][0]
        c.require(re.fullmatch(r'ubuntu-24\.04 ImageVersion=[A-Za-z0-9._-]{1,60}',
                               run['environment']['runner_image']) and
                  re.fullmatch(r'[A-Za-z0-9._+-]{1,100}', run['environment']['kernel']) and
                  re.fullmatch(r'[A-Za-z0-9._+-]{1,80}', run['environment']['docker_version']),
                  'hosted runner image metadata missing')
        result['runner'] = dict(image_version=run['environment']['runner_image'],
                                kernel=run['environment']['kernel'],
                                docker_version=run['environment']['docker_version'],
                                logical_cpus=resource['logical_cpus'],
                                available_memory_bytes=resource['available_memory_bytes'],
                                available_disk_bytes=resource['available_disk_bytes'])
        c.require(run['attempt'] == config['hosted_attempt'], 'hosted attempt identity mismatch')
        result['github_run_id'] = config['hosted_run_id']
        result['github_attempt'] = config['hosted_attempt']
    return result


def export(directory, archive):
    result = summary(directory)
    run = json.loads(read_private(Path(directory)/'run.json'))
    receipts = [{key: row[key] for key in COMMAND_FIELDS} for row in run['execution']['commands']]
    c.require(all(re.fullmatch(r'[a-z0-9-]+', row['operation']) for row in receipts),
              'unsafe command operation')
    data, commands = encoded(result), encoded(receipts)
    index = encoded(dict(files=[dict(path=name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                                for name, raw in (('summary.json', data), ('commands.json', commands))]))
    files = (data, commands, index, (hashlib.sha256(index).hexdigest()+'\n').encode())
    archive = Path(archive)
    private_dir(archive.parent)
    c.safe_path(str(archive), archive.parent)
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as target, gzip.GzipFile(fileobj=target, mode='wb', filename='', mtime=0) as compressed, \
         tarfile.open(fileobj=compressed, mode='w|') as tar:
        for name, raw in zip(FILES, files):
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            item.mode = 0o600
            tar.addfile(item, io.BytesIO(raw))
    c.require(archive.stat().st_size <= MAX_ARCHIVE, 'public archive overflow')
    return verify_archive(archive)


def verify_archive(archive, destination=None):
    files = read_fixed_tar(archive, FILES, MAX_ARCHIVE, MAX_EXPANDED, 2 * 1024**2)
    c.require(all(encoded(json.loads(files[name])) == files[name]
                  for name in ('summary.json', 'commands.json', 'artifacts.json')),
              'noncanonical public JSON')
    c.require(re.fullmatch(rb'[0-9a-f]{64}\n', files['artifacts.sha256']) is not None and
              hashlib.sha256(files['artifacts.json']).hexdigest().encode() == files['artifacts.sha256'].strip(),
              'public artifact index checksum mismatch')
    index = json.loads(files['artifacts.json'])
    c.require(index == dict(files=[dict(path=name, bytes=len(files[name]),
                                       sha256=hashlib.sha256(files[name]).hexdigest())
                                   for name in ('summary.json', 'commands.json')]),
              'public artifact checksum/length mismatch')
    result = json.loads(files['summary.json'])
    hosted = result.get('qualification') == 'hosted-runtime-observation'
    c.require(set(result) == SUMMARY_FIELDS | ({'runner','github_run_id','github_attempt'} if hosted else set()) and
              result['schema_version'] == 'aegis.integration.public-summary/v1' and
              result['qualification'] in {'historical-local-M2.6', 'hosted-runtime-observation'} and result['outcome'] == 'PASS' and
              re.fullmatch(r'[0-9a-f]{32}', result['run_id']) and
              re.fullmatch(c.SHA, result['candidate_commit']) and
              re.fullmatch(c.SHA, result['candidate_tree']) and
              re.fullmatch(c.SHA, result['harness_revision']) and
              re.fullmatch(c.SHA256, result['candidate_sha256']) and
              re.fullmatch(c.SHA256, result['lock_sha256']) and
              set(result['cases']) == set(m26.CASES) and all(v == 'PASS' for v in result['cases'].values()) and
              result['admission_pass'] == 11 and result['signature_pass'] == 9 and
              len(result['git_revisions']) == 3 and all(re.fullmatch(c.SHA, v) for v in result['git_revisions']) and
              all(type(result[k]) is int and result[k] >= 0 for k in
                  ('drift_correction_ms', 'rollback_recovery_ms', 'policy_realization_ms',
                   'connectivity_restoration_ms', 'isolation_restoration_ms',
                   'sampled_memory_peak_bytes', 'sampled_disk_peak_bytes', 'command_receipt_count')) and
              result['cleanup_verified'] is True and result['independent_absence'] is True,
              'public summary invalid')
    if hosted:
        runner = result['runner']
        c.require(re.fullmatch(r'[0-9]+', result['github_run_id']) and
                  type(result['github_attempt']) is int and result['github_attempt'] >= 1 and
                  set(runner) == RUNNER_FIELDS and
                  re.fullmatch(r'ubuntu-24\.04 ImageVersion=[A-Za-z0-9._-]{1,60}', runner['image_version']) and
                  re.fullmatch(r'[A-Za-z0-9._+-]{1,100}', runner['kernel']) and
                  re.fullmatch(r'[A-Za-z0-9._+-]{1,80}', runner['docker_version']) and
                  all(type(runner[k]) is int and runner[k] > 0 for k in
                      ('logical_cpus','available_memory_bytes','available_disk_bytes')),
                  'hosted runner metadata invalid')
    commands = json.loads(files['commands.json'])
    c.require(len(commands) == result['command_receipt_count'] and all(
              set(row) == set(COMMAND_FIELDS) and re.fullmatch(r'[a-z0-9-]+', row['operation']) and
              type(row['duration_ms']) is int and row['duration_ms'] >= 0 and
              type(row['exit_code']) is int and
              all(type(row[k]) is bool for k in ('timed_out', 'truncated', 'interrupted')) and
              c.timestamp(row['started_at']) <= c.timestamp(row['finished_at']) and
              not any(row[k] for k in ('timed_out', 'truncated', 'interrupted'))
              for row in commands), 'public command receipts invalid')
    if destination is not None:
        destination = private_dir(destination)
        c.require(not any(destination.iterdir()), 'extraction destination not empty')
        for name in FILES:
            path = c.safe_path(str(destination/name), destination)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(files[name])
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('archive', type=Path)
    args = parser.parse_args()
    result = export(args.directory, args.archive)
    print(json.dumps(dict(outcome=result['outcome'], archive_bytes=args.archive.stat().st_size,
                          archive_sha256=hashlib.sha256(args.archive.read_bytes()).hexdigest()), sort_keys=True))
