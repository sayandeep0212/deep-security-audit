import datetime, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

S = Path(__file__).resolve().parent.parent / "skills/deep-security-audit/scripts"
sys.path.insert(0, str(S))
import fuzz, report, scan  # noqa: E402

# Deliberately vulnerable sample. The secret is assembled so this file holds no literal key.
APP = '''import os, pickle, subprocess, requests
SECRET = os.environ.get("JWT_SECRET", "dev-secret-123")
@app.route("/user")
def user():
    db.execute(f"SELECT * FROM users WHERE id = {request.args['id']}")
    subprocess.run(request.args["c"], shell=True)
    pickle.loads(request.data)
    requests.get(request.args["url"], verify=False)
'''
KEY = "AKIA" + "Q3EGR7ZJ2MNP4TUV"
WF = '''on: pull_request_target
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
'''


def make(root):
    (root / "app.py").write_text(APP + f'aws = "{KEY}"\n')
    (root / ".github/workflows").mkdir(parents=True)
    (root / ".github/workflows/ci.yml").write_text(WF)
    (root / "node_modules").mkdir()
    (root / "node_modules/x.js").write_text("eval(a)\n")
    os.symlink("/etc/passwd", root / "link.py")


def run(script, *args):
    return subprocess.run([sys.executable, str(S / script), *args], capture_output=True, text=True)


class Scripts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name, "repo")
        self.root.mkdir()
        self.out = Path(self.tmp.name, "out")
        make(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_scan_finds_planted_leads_and_redacts(self):
        res = scan.scan(self.root.resolve())
        rules = {l["rule"] for l in res["leads"]}
        for r in ["sql-string-build", "cmd-shell", "unsafe-deserialize", "tls-off", "fallback-secret",
                  "secret-aws-access-key", "gha-prt", "gha-injection", "gha-unpinned"]:
            self.assertIn(r, rules)
        dumped = json.dumps(res)
        self.assertNotIn(KEY, dumped)
        self.assertNotIn("dev-secret-123", dumped)
        self.assertNotIn("node_modules/x.js", [l["file"] for l in res["leads"]])
        self.assertIn({"path": "link.py", "reason": "symlink"}, res["skipped"])

    def test_pipeline_gates(self):
        o, r = str(self.out), str(self.root)
        self.assertEqual(run("inventory.py", r, "--out", o).returncode, 0)
        self.assertNotEqual(run("inventory.py", r, "--out", o).returncode, 0)  # no overwrite
        finding = {"id": "F1", "title": "SQL injection", "status": "confirmed", "severity": "high",
                   "file": "app.py", "line": 5, "attacker": "anonymous", "impact": "reads all users",
                   "trace": ["app.py:3", "app.py:5"], "evidence": "source", "refutation": "no guard",
                   "fix": "bind parameters"}
        fj = self.out / "findings.json"
        fj.write_text(json.dumps([finding]))
        self.assertEqual(run("report.py", "--out", o).returncode, 2)  # units still pending
        ledger = json.loads((self.out / "coverage.json").read_text())
        for u in ledger["units"]:
            u.update(status="reviewed", checked=["injection"])
        (self.out / "coverage.json").write_text(json.dumps(ledger))
        self.assertEqual(run("report.py", "--out", o).returncode, 0)
        self.assertEqual(run("report.py", "--out", o, "--fail-on", "high").returncode, 1)
        self.assertIn("SQL injection", (self.out / "REPORT.md").read_text())
        self.assertEqual(len(json.loads((self.out / "results.sarif").read_text())["runs"][0]["results"]), 1)

    def test_changed_or_new_files_reopen_audit(self):
        o, r = str(self.out), str(self.root)
        run("inventory.py", r, "--out", o)
        ledger = json.loads((self.out / "coverage.json").read_text())
        for u in ledger["units"]:
            u.update(status="reviewed", checked=["injection"])
        (self.out / "coverage.json").write_text(json.dumps(ledger))
        (self.out / "findings.json").write_text("[]")
        self.assertEqual(run("report.py", "--out", o).returncode, 0)
        (self.root / "app.py").write_text("x = 1\n")
        self.assertIn("CHANGED SINCE", run("report.py", "--out", o).stderr)
        (self.root / "new.py").write_text("y = 2\n")
        self.assertIn("NEW FILE", run("report.py", "--out", o).stderr)

    def test_bad_findings_rejected(self):
        bad = [{"id": "F1", "title": "x", "status": "confirmed", "severity": "high",
                "file": "../../etc/passwd", "line": 1}]
        errs = "\n".join(report.check_findings(bad, self.root.resolve()))
        self.assertIn("missing 'trace'", errs)
        self.assertIn("not inside", errs)
        self.assertTrue(report.check_findings({}, self.root))

    def test_fuzz_scope(self):
        scope = {"authorized_by": "T-1", "expires": "2027-01-01", "hosts": ["staging.example.test"]}
        day = datetime.date(2026, 12, 26)
        ok = fuzz.build(scope, "https://staging.example.test/FUZZ", "w.txt", today=day)
        self.assertEqual(ok[ok.index("-rate") + 1], "10")
        for url, rate in [("https://evil.test/FUZZ", None), ("https://FUZZ.example.test/", None),
                          ("https://staging.example.test@evil.test/FUZZ", None),
                          ("https://staging.example.test/x", None),
                          ("https://staging.example.test/FUZZ", 500),
                          ("https://staging.example.test/FUZZ", 0)]:
            with self.assertRaises(ValueError):
                fuzz.build(scope, url, "w.txt", rate, today=day)
        with self.assertRaises(ValueError):
            fuzz.build(scope, "https://staging.example.test/FUZZ", "w.txt", today=datetime.date(2028, 1, 1))


if __name__ == "__main__":
    unittest.main()
