import io, json, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from secret_guardrail.scanner import scan_text, scan_diff, scan_paths, shannon_entropy, load_allowlist
from secret_guardrail.cli import main

# Fake, non-functional test fixtures only.
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

class TestRules(unittest.TestCase):
    def rules(self, text, **kw): return [f.rule for f in scan_text(text, **kw)]
    def test_aws_key(self): self.assertIn("aws-access-key-id", self.rules(f"k={AWS}"))
    def test_aws_secret(self):
        self.assertIn("aws-secret-access-key",
            self.rules("aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'"))
    def test_github_token(self): self.assertIn("github-token", self.rules(f"token {GH}"))
    def test_github_pat(self):
        self.assertIn("github-token", self.rules("github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789abcd"))
    def test_private_key(self):
        self.assertIn("private-key", self.rules("-----BEGIN RSA PRIVATE KEY-----"))
    def test_openssh_key(self):
        self.assertIn("private-key", self.rules("-----BEGIN OPENSSH PRIVATE KEY-----"))
    def test_slack(self): self.assertIn("slack-token", self.rules("xoxb-1234567890-abcdefghij"))
    def test_google_key(self): self.assertIn("google-api-key", self.rules("AIza" + "SyD1234567890abcdefghijklmnopqrstuv"))
    def test_generic_password(self):
        self.assertIn("generic-password", self.rules('password = "Tr0ub4dor&3xample"'))
    def test_basic_auth_url(self):
        self.assertIn("basic-auth-url", self.rules("https://user:s3cr3tpass@example.com/x"))
    def test_clean_code(self):
        self.assertEqual([], scan_text("import os\nkey = os.environ['API_KEY']\nprint('hello')"))
    def test_placeholder_ignored(self):
        self.assertEqual([], scan_text('password = "changeme"'))
    def test_github_actions_secret_ref_ignored(self):
        self.assertEqual([], scan_text("password: ${{ secrets.DB_PASSWORD }}"))
    def test_preview_redacted(self):
        f = scan_text(f"k={AWS}")[0]
        self.assertNotIn(AWS, f.preview); self.assertIn("…", f.preview)
    def test_line_number(self):
        self.assertEqual(3, scan_text(f"a\nb\nk={AWS}")[0].line)
    def test_inline_allow(self):
        self.assertEqual([], scan_text(f"k={AWS}  # secret-guardrail: allow"))
    def test_allowlist_value(self):
        self.assertEqual([], scan_text(f"k={AWS}", allowlist=[AWS]))
    def test_allowlist_path(self):
        self.assertEqual([], scan_text(f"k={AWS}", path="tests/fixture.py", allowlist=["tests/*"]))

class TestEntropy(unittest.TestCase):
    def test_entropy_ordering(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), shannon_entropy("aB3$xY9!qW7#"))
    def test_entropy_empty(self): self.assertEqual(0.0, shannon_entropy(""))
    def test_high_entropy_flagged(self):
        rules = [f.rule for f in scan_text('api_token = "aB3xY9qW7zK2mN8pL4vR6tS1"')]
        self.assertTrue(rules)  # generic and/or entropy rule fires
    def test_low_entropy_not_flagged_by_entropy(self):
        findings = scan_text('token = "aaaaaaaaaaaaaaaaaaaaaa"', check_entropy=True)
        self.assertNotIn("high-entropy-string", [f.rule for f in findings])

class TestDiffAndPaths(unittest.TestCase):
    def test_diff_only_added_lines(self):
        diff = f"+++ b/app.py\n@@ -1,2 +1,2 @@\n-k={AWS}\n+key = os.environ['K']\n"
        self.assertEqual([], scan_diff(diff))
    def test_diff_added_secret(self):
        diff = f"+++ b/app.py\n@@ -1 +1 @@\n+k={AWS}\n"
        f = scan_diff(diff); self.assertEqual(1, len(f)); self.assertEqual("app.py", f[0].path)
    def test_scan_directory_skips_git(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "ok.py").write_text("x=1\n")
            Path(d, "bad.py").write_text(f"k='{AWS}'\n")
            g = Path(d, ".git"); g.mkdir(); Path(g, "c").write_text(AWS)
            findings = scan_paths([d])
            self.assertEqual(1, len(findings))
    def test_allowlist_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "allow.txt"); p.write_text("# comment\ntests/*\n\n")
            self.assertEqual(["tests/*"], load_allowlist(p))
    def test_missing_allowlist(self): self.assertEqual([], load_allowlist("/nope/none"))

class TestCLI(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf): code = main(argv)
        return code, buf.getvalue()
    def test_exit_0_clean(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.py").write_text("x=1\n")
            code, out = self.run_cli([d]); self.assertEqual(0, code); self.assertIn("OK", out)
    def test_exit_1_secret(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.py").write_text(f"k='{AWS}'\n")
            code, out = self.run_cli([d]); self.assertEqual(1, code); self.assertIn("FAIL", out)
    def test_json_format(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.py").write_text(f"k='{AWS}'\n")
            code, out = self.run_cli(["--format", "json", d])
            self.assertEqual(1, code); self.assertEqual("aws-access-key-id", json.loads(out)[0]["rule"])

if __name__ == "__main__":
    unittest.main()
