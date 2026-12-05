"""Read-only M2.5 registry and signature prerequisite checks; never creates a cluster."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request

from integration.harness import contracts as c
from integration.harness.runtime import Executor, private_dir

REPOSITORY = 'ghcr.io/nhatminh06/aegis-api'
ISSUER = 'https://token.actions.githubusercontent.com'
RELEASE = r'^https://github\.com/nhatminh06/aegis-api/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
WRONG = r'^https://github\.com/nhatminh06/aegis-api/\.github/workflows/wrong-signer-test\.yml@refs/heads/main$'
COSIGN_SHA256 = 'c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644'
CURRENT = 'sha256:71404813fa3521ebbb1ff25ae2e8ab67613ab40f6939612c9af775db3c044e77'
WRONG_IMAGE = 'sha256:63571b7666b670a56e622f446c0a704f47f724c0ad53ea4f137537b948002c00'
CHILD = 'sha256:934ff5327e47bcd513b18181c0a503661bb55fdb0e5333aa13657ce393a39900'
HISTORICAL_INDEX = 'sha256:7e025135b6bbcfd8f895808472539674966a46f8c044424b6664e57297845b0f'
HISTORICAL_CHILD = 'sha256:239a0065e1694b98ed4c8b96964ffd26057da412c5b0cda1d15003f19a1ec4ce'
ACCEPT = ','.join(('application/vnd.oci.image.index.v1+json',
                   'application/vnd.oci.image.manifest.v1+json',
                   'application/vnd.docker.distribution.manifest.list.v2+json',
                   'application/vnd.docker.distribution.manifest.v2+json'))


def observed_at():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class Registry:
    def __init__(self, host, repository):
        c.require(host in {'ghcr.io', 'reg.kyverno.io'} and
                  re.fullmatch(r'[a-z0-9][a-z0-9/_-]+', repository), 'unapproved registry/repository')
        self.host, self.repository, self.token = host, repository, None

    def read(self, path):
        c.require(re.fullmatch(r'(manifests|blobs|referrers)/[A-Za-z0-9:._-]+|tags/list', path),
                  'unsafe registry path')
        url = 'https://'+self.host+'/v2/'+self.repository+'/'+path
        for attempt in range(2):
            headers = {'Accept': ACCEPT, 'User-Agent': 'aegis-m25-prerequisites'}
            if self.token:
                headers['Authorization'] = 'Bearer '+self.token
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
                    raw = response.read(2*1024**2+1)
                    c.require(len(raw) <= 2*1024**2, 'registry metadata exceeds bound')
                    return dict(status=response.status, data=raw,
                                content_digest=response.headers.get('Docker-Content-Digest'),
                                next_page=response.headers.get('Link'))
            except urllib.error.HTTPError as error:
                status = error.code
                challenge = error.headers.get('WWW-Authenticate', '')
                error.close()
                if status != 401 or attempt:
                    return dict(status=status, data=b'', content_digest=None, next_page=None)
                fields = dict(re.findall(r'(\w+)="([^"]+)"', challenge))
                realm = fields.get('realm', '')
                c.require(realm in {'https://ghcr.io/token', 'https://reg.kyverno.io/token'} and
                          fields.get('service') in {'ghcr.io', 'reg.kyverno.io'}, 'unapproved registry auth realm')
                query = urllib.parse.urlencode(dict(service=fields['service'],
                    scope='repository:'+self.repository+':pull'))
                with urllib.request.urlopen(realm+'?'+query, timeout=30) as response:
                    value = response.read(65537)
                c.require(len(value) <= 65536, 'registry token response overflow')
                self.token = json.loads(value)['token']
        raise c.Invalid('registry authentication unresolved')


def retain(directory, name, raw):
    c.require(re.fullmatch(r'[a-z0-9_.-]+', name) is not None, 'unsafe receipt name')
    target = directory/name
    c.require(not target.is_symlink(), 'receipt symlink')
    target.write_bytes(raw)
    target.chmod(0o600)
    return dict(path=name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def manifest(registry, reference, directory, label):
    response = registry.read('manifests/'+reference)
    c.require(response['status'] == 200, 'image manifest unavailable: '+label+' HTTP '+str(response['status']))
    raw = response['data']
    digest = 'sha256:'+hashlib.sha256(raw).hexdigest()
    c.require(not reference.startswith('sha256:') or reference == digest, 'image digest mismatch')
    c.require(response['content_digest'] in {None, digest}, 'registry digest header mismatch')
    obj = json.loads(raw)
    result = dict(digest=digest, media_type=obj.get('mediaType'),
                  manifest=retain(directory, label+'.json', raw), observed_at=observed_at())
    children = obj.get('manifests')
    if children is not None:
        selected = [x for x in children if x.get('platform', {}).get('os') == 'linux' and
                    x.get('platform', {}).get('architecture') == 'amd64']
        c.require(len(selected) == 1, 'exactly one Linux/amd64 image required')
        child = manifest(registry, selected[0]['digest'], directory, label+'-amd64')
        result.update(platform_digest=child['digest'], architecture='amd64', os='linux',
                      config_digest=child['config_digest'], child=child)
    else:
        config = registry.read('blobs/'+obj['config']['digest'])
        c.require(config['status'] == 200 and
                  'sha256:'+hashlib.sha256(config['data']).hexdigest() == obj['config']['digest'],
                  'image configuration digest mismatch')
        facts = json.loads(config['data'])
        c.require(facts['os'] == 'linux' and facts['architecture'] == 'amd64', 'fixture platform mismatch')
        result.update(platform_digest=digest, config_digest=obj['config']['digest'],
                      os=facts['os'], architecture=facts['architecture'],
                      config=retain(directory, label+'-config.json', config['data']))
    return result


def signature_metadata(registry, digest, directory, label):
    results = {}
    for name, path in (('legacy_signature', 'manifests/sha256-'+digest.split(':')[1]+'.sig'),
                       ('oci_referrers', 'referrers/'+digest),
                       ('fallback_referrers', 'manifests/sha256-'+digest.split(':')[1])):
        response = registry.read(path)
        c.require(response['status'] in {200, 404}, 'signature lookup unavailable: '+name)
        c.require(not response['next_page'], 'incomplete paginated signature inventory: '+name)
        results[name] = dict(status=response['status'])
        if response['status'] == 200:
            results[name]['receipt'] = retain(directory, label+'-'+name+'.json', response['data'])
            if name != 'legacy_signature':
                obj = json.loads(response['data'])
                results[name]['descriptors'] = [dict(digest=x['digest'], media_type=x.get('mediaType'),
                    artifact_type=x.get('artifactType')) for x in obj.get('manifests', [])]
    return results


def classify_verification(exit_code, output, digest, subject_pattern, manifest_exists):
    """Prerequisite classification only; none of these outcomes is an admission PASS."""
    if not manifest_exists:
        return 'BLOCKED_MANIFEST_UNAVAILABLE'
    if exit_code == 0:
        start = output.find('[{"critical"')
        c.require(start >= 0, 'Cosign verified payload missing')
        payload, _ = json.JSONDecoder().raw_decode(output[start:])
        c.require(payload and all(x['critical']['image']['docker-manifest-digest'] == digest and
                  x['optional'].get('Issuer') == ISSUER and
                  re.fullmatch(subject_pattern, x['optional'].get('Subject', '')) for x in payload),
                  'Cosign verified claims/identity mismatch')
        return 'CRYPTOGRAPHICALLY_VERIFIED'
    if re.search(r'^Error: no signatures found$', output, re.M):
        return 'NO_IMAGE_SIGNATURE_FOUND'
    if 'none of the expected identities matched' in output:
        return 'IDENTITY_MISMATCH'
    return 'BLOCKED_VERIFICATION_ERROR'


def verify(binary, directory, digest, subject_pattern, label, repository=REPOSITORY):
    c.require(hashlib.sha256(binary.read_bytes()).hexdigest() == COSIGN_SHA256,
              'Cosign binary checksum mismatch')
    home = private_dir(directory/'cosign-home')
    environment = dict(PATH='/usr/bin:/bin', LANG='C.UTF-8', HOME=str(home),
                       DOCKER_CONFIG=str(home/'.docker'))
    executor = Executor(environment)
    raw = executor.run('m25-cosign-verify', [str(binary), 'verify',
        '--certificate-identity-regexp', subject_pattern, '--certificate-oidc-issuer', ISSUER,
        '--output', 'json', repository+'@'+digest], timeout=90, allow_failure=True)
    text = raw.decode('utf-8', 'replace')
    record = executor.records[-1]
    classification = classify_verification(record['exit_code'], text, digest, subject_pattern, True)
    return dict(classification=classification, exit_code=record['exit_code'],
                duration_ms=record['duration_ms'], issuer=ISSUER, subject_pattern=subject_pattern,
                receipt=retain(directory, label+'-cosign.txt', raw), observed_at=observed_at())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cosign', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    directory = private_dir(args.output.absolute())
    registry = Registry('ghcr.io', 'nhatminh06/aegis-api')
    result = dict(schema_version='aegis.integration.signatures/v1', profile='M2.5',
                  observed_at=observed_at(), runtime_qualification='NOT_RUN', fixtures=[])
    for label, digest, cases, pattern in (
            ('current-release', CURRENT, ['SIG-01', 'SIG-08', 'SIG-09'], RELEASE),
            ('wrong-signer', WRONG_IMAGE, ['SIG-03'], WRONG),
            ('unsigned-child', CHILD, ['SIG-02'], RELEASE),
            ('historical-release', HISTORICAL_INDEX, ['SIG-04'], RELEASE),
            ('historical-child', HISTORICAL_CHILD, ['SIG-04'], RELEASE)):
        fixture = dict(name=label, repository=REPOSITORY, cases=cases, digest=digest)
        try:
            fixture['image'] = manifest(registry, digest, directory, label)
            fixture['signature_metadata'] = signature_metadata(registry, digest, directory, label)
            fixture['verification'] = verify(args.cosign.resolve(), directory, digest, pattern, label)
            if label == 'wrong-signer':
                fixture['authorized_identity_check'] = verify(args.cosign.resolve(), directory, digest, RELEASE,
                                                             label+'-release-policy')
            fixture['prerequisite_status'] = 'OBSERVED'
        except (c.Invalid, OSError, ValueError) as error:
            fixture.update(prerequisite_status='BLOCKED', failure_category=type(error).__name__)
            if isinstance(error, c.Invalid):
                fixture['reason'] = str(error)
        result['fixtures'].append(fixture)
    current, wrong, child, parent, historical = result['fixtures']
    checks = dict(signed=current.get('verification', {}).get('classification') == 'CRYPTOGRAPHICALLY_VERIFIED',
                  wrong_signer=wrong.get('verification', {}).get('classification') == 'CRYPTOGRAPHICALLY_VERIFIED' and
                    wrong.get('authorized_identity_check', {}).get('classification') == 'IDENTITY_MISMATCH',
                  unsigned=child.get('verification', {}).get('classification') == 'NO_IMAGE_SIGNATURE_FOUND',
                  historical_parent=parent.get('verification', {}).get('classification') == 'CRYPTOGRAPHICALLY_VERIFIED',
                  historical_child=historical.get('verification', {}).get('classification') == 'NO_IMAGE_SIGNATURE_FOUND' and
                    parent.get('image', {}).get('platform_digest') == historical['digest'])
    result['prerequisite_checks'] = checks
    # Referrer 404 alone is never evidence of unsigned status; retain the complete tag listing too.
    tags = registry.read('tags/list')
    checks['complete_tag_inventory'] = tags['status'] == 200 and not tags['next_page']
    if checks['complete_tag_inventory']:
        result['tag_inventory'] = retain(directory, 'tags.json', tags['data'])
        tag_names = json.loads(tags['data'])['tags']
        for fixture in (child, historical):
            metadata = fixture.get('signature_metadata', {})
            digest_tag = 'sha256-'+fixture['digest'].split(':')[1]
            # A nonempty OCI list needs artifact inspection; legacy Cosign absence cannot overrule it.
            complete = all(metadata.get(name, {}).get('status') in {200, 404} and
                           not metadata.get(name, {}).get('descriptors')
                           for name in ('oci_referrers', 'fallback_referrers'))
            fixture['unsigned_discovery_complete'] = complete and digest_tag+'.sig' not in tag_names
            fixture['attestation_tag_present'] = digest_tag+'.att' in tag_names
            if not fixture['unsigned_discovery_complete']:
                fixture['prerequisite_status'] = 'BLOCKED'
                fixture['reason'] = 'Image signature discovery incomplete; inspect OCI artifacts'
    else:
        child['prerequisite_status'] = historical['prerequisite_status'] = 'BLOCKED'
    checks['unsigned'] = checks['unsigned'] and child.get('prerequisite_status') == 'OBSERVED' and bool(child.get('unsigned_discovery_complete'))
    checks['historical_child'] = checks['historical_child'] and historical.get('prerequisite_status') == 'OBSERVED' and bool(historical.get('unsigned_discovery_complete'))
    # Dedicated owner-approved sibling; registry publication itself is never performed here.
    sibling_repository='ghcr.io/nhatminh06/aegis-api-sig07-fixture'
    sibling_digest='sha256:ed84a6322182b637800fd90f3a72e522bc4e84330cedaf534051981f3ad484a4'
    sibling=dict(repository=sibling_repository,digest=sibling_digest,prerequisite_status='BLOCKED')
    try:
        registry=Registry('ghcr.io','nhatminh06/aegis-api-sig07-fixture')
        sibling['image']=manifest(registry,sibling_digest,directory,'sig07-target')
        sibling['signature_metadata']=signature_metadata(registry,sibling_digest,directory,'sig07-target')
        tags=registry.read('tags/list')
        c.require(tags['status']==200 and not tags['next_page'],'incomplete sibling tag inventory')
        c.require(json.loads(tags['data'])['tags']==['m2-5-sig07-v1'],'unexpected sibling artifact inventory')
        c.require(all(x['status']==404 for x in sibling['signature_metadata'].values()),'sibling signature/referrer metadata exists')
        sibling['verification']=verify(args.cosign.resolve(),directory,sibling_digest,RELEASE,'sig07-target',sibling_repository)
        c.require(sibling['verification']['classification']=='NO_IMAGE_SIGNATURE_FOUND','sibling unsigned verification incomplete')
        sibling['prerequisite_status']='OBSERVED'
    except (c.Invalid,OSError,ValueError) as error:
        sibling['failure_category']=type(error).__name__
    checks['SIG_07']=sibling['prerequisite_status']=='OBSERVED'
    result['coverage']=dict(SIG_07=sibling,unsigned='No Cosign image signature; build attestations are distinct and may exist')
    result['status']='M2_5_PREREQUISITES_PASS' if all(checks.values()) else 'M2_5_PREREQUISITES_BLOCKED'
    retain(directory, 'prerequisites.json', json.dumps(result, sort_keys=True, indent=2).encode()+b'\n')
    print(json.dumps(dict(status=result['status'], fixtures=[dict(name=x['name'], digest=x['digest'],
          classification=x.get('verification', {}).get('classification', 'BLOCKED_VERIFICATION_ERROR')) for x in result['fixtures']]), indent=2))
    return 3 if result['status'] == 'M2_5_PREREQUISITES_BLOCKED' else 0


if __name__ == '__main__':
    raise SystemExit(main())
