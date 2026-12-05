"""Prerequisite classification controls, not runtime admission evidence."""
import json
import unittest

from integration.harness import contracts as c
from integration.harness.m25_prerequisites import (CURRENT, ISSUER, RELEASE,
                                                  classify_verification)


class SignaturePrerequisitesTest(unittest.TestCase):
    def test_valid_signature_requires_bound_digest_and_authorized_identity(self):
        payload=[dict(critical=dict(image={'docker-manifest-digest':CURRENT}),
                      optional=dict(Issuer=ISSUER,Subject='https://github.com/nhatminh06/aegis-api/.github/workflows/release.yml@refs/tags/v0.1.5'))]
        raw=json.dumps(payload,separators=(',',':'))
        self.assertEqual(classify_verification(0,raw,CURRENT,RELEASE,True),'CRYPTOGRAPHICALLY_VERIFIED')
        for key,value in [('Issuer','https://untrusted.invalid'),('Subject','https://untrusted.invalid')]:
            original=payload[0]['optional'][key];payload[0]['optional'][key]=value
            with self.assertRaises(c.Invalid):classify_verification(0,json.dumps(payload,separators=(',',':')),CURRENT,RELEASE,True)
            payload[0]['optional'][key]=original
        with self.assertRaises(c.Invalid):classify_verification(0,raw,'sha256:'+'a'*64,RELEASE,True)

    def test_missing_manifest_and_external_errors_never_prove_unsigned(self):
        self.assertEqual(classify_verification(1,'Error: no signatures found',CURRENT,RELEASE,False),'BLOCKED_MANIFEST_UNAVAILABLE')
        for text in ('Error: HTTP 429', 'Error: registry timeout', 'Error: x509: unknown authority',
                     'Error: no signatures found due to registry timeout'):
            self.assertEqual(classify_verification(1,text,CURRENT,RELEASE,True),'BLOCKED_VERIFICATION_ERROR')

    def test_unsigned_and_wrong_identity_are_distinct(self):
        self.assertEqual(classify_verification(10,'Error: no signatures found\n',CURRENT,RELEASE,True),'NO_IMAGE_SIGNATURE_FOUND')
        self.assertEqual(classify_verification(12,'Error: none of the expected identities matched',CURRENT,RELEASE,True),'IDENTITY_MISMATCH')


if __name__=='__main__':unittest.main()
