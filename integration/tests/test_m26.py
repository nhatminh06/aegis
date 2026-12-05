"""Expected network drops must differ from broken probes."""
import subprocess
import unittest

from integration.harness import contracts as c
from integration.harness.m26 import NetworkBackend, denied_response


class NetworkAssertions(unittest.TestCase):
    def test_classifier_and_receipt_wrapper(self):
        self.assertTrue(denied_response(1,'wget: download timed out'))
        for text in ('connection refused','not found','bad address','no such host','HTTP/1.1 404'):
            self.assertFalse(denied_response(1,text))
        backend=object.__new__(NetworkBackend)
        def invoke(_,argv,**kwargs):
            result=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            if result.returncode:raise c.Invalid('assertion child failed')
            return result.stdout
        backend.invoke=invoke
        success=['/usr/bin/python3','-c','print(\'{"status":"ok"}\')']
        denied=['/usr/bin/python3','-c','import sys; print("wget: download timed out"); sys.exit(1)']
        broken=['/usr/bin/python3','-c','import sys; print("connection refused"); sys.exit(1)']
        self.assertEqual(backend.asserted_command('test','allowed',success)['exit_code'],0)
        self.assertEqual(backend.asserted_command('test','denied',denied)['exit_code'],1)
        self.assertEqual(backend.asserted_command('test','negative',broken)['exit_code'],1)
        with self.assertRaises(c.Invalid):backend.asserted_command('test','denied',broken)
