import unittest
from urlpeek import defang, inspect_url


class TestUrlPeek(unittest.TestCase):
    def test_clean_url(self):
        r = inspect_url("https://www.google.com/search?q=test")
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["flags"], [])

    def test_phishing_signals(self):
        r = inspect_url("https://google.com@xn--paypa1-xyz.xyz/login?redirect=https://evil.com")
        self.assertIn("at_credential_trap", r["flags"])
        self.assertIn("punycode_idn", r["flags"])
        self.assertIn("risky_tld", r["flags"])
        self.assertIn("redirect_or_shortener", r["flags"])
        self.assertIn("brand_lookalike", r["flags"])
        self.assertEqual(r["score"], 100)

    def test_raw_ip_and_defang(self):
        r = inspect_url("http://192.168.1.50/verify")
        self.assertIn("raw_ip_host", r["flags"])
        self.assertEqual(defang("https://evil.xyz/path"), "hxxps://evil[.]xyz/path")


if __name__ == "__main__":
    unittest.main()
