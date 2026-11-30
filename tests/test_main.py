import unittest
from main import build_policy
class CSPDraftTests(unittest.TestCase):
    def test_builds_policy(self):
        policy,warnings=build_policy({"default-src":["'self'"],"object-src":["'none'"],"base-uri":["'self'"]})
        self.assertIn("default-src 'self'",policy); self.assertEqual(warnings,[])
    def test_flags_unsafe_inline(self):
        _,warnings=build_policy({"script-src":["'self'","'unsafe-inline'"]})
        self.assertTrue(any("unsafe-inline" in x for x in warnings))
    def test_rejects_unknown_directive(self):
        with self.assertRaises(ValueError): build_policy({"made-up":["'self'"]})
if __name__=="__main__": unittest.main()
