import unittest
from analyzer import analyze_url
class AnalyzerTests(unittest.TestCase):
    def test_https_example_has_no_flags(self):
        self.assertEqual(analyze_url("https://example.com")["score"],0)
    def test_http_is_flagged(self):
        self.assertGreaterEqual(analyze_url("http://example.com")["score"],15)
    def test_ip_and_login_terms_raise_score(self):
        self.assertEqual(analyze_url("http://192.0.2.1/login/verify")["level"],"high")
    def test_invalid_host_rejected(self):
        with self.assertRaises(ValueError): analyze_url("not-a-domain")
    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError): analyze_url("")
if __name__=="__main__": unittest.main()
