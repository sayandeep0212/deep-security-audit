import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

S = Path(__file__).resolve().parent.parent / "skills" / "deep-security-audit" / "scripts"
sys.path.insert(0, str(S))


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, S / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load script: {name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


common = _load_script("common")
fuzz = _load_script("fuzz")
report = _load_script("report")
scan = _load_script("scan")

# Secrets are assembled at runtime so this test file contains zero literal keys.
AWS_KEY = "AKIA" + "Q3EGR7ZJ2MNP4TUV"
STRIPE_KEY = "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv"
WHSEC = "whsec_" + "1234567890abcdef1234567890abcdef"
RZP_KEY = "rzp_live_" + "AbCdEf1234567890"
DEV_SECRET = "dev-secret-" + "12345"

APP = '''import os, pickle, subprocess, requests, yaml
SECRET = os.environ.get("JWT_SECRET", "''' + DEV_SECRET + '''")

@app.route("/admin/data")
@login_required
def admin_data():
    db.execute(
        f"SELECT * FROM users "
        f"WHERE id = {request.args['id']}"
    )
    subprocess.run(
        request.args["c"],
        shell=True,
    )
    pickle.loads(request.data)
    yaml.load(request.data)
    requests.get(
        request.args["url"],
        verify=False,
    )
    try:
        risky()
    except Exception:
        pass

@app.route("/billing/export")
def billing_export():
    return db.execute("SELECT * FROM invoices")

def verify_sig(sig, body):
    try:
        return hmac_check(sig, body)
    except Exception:
        return True

def charge_user(req):
    return charge(req.body.price, req.body.qty)
'''

WF = '''on: pull_request_target
jobs:
  a:
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
'''


def make_repo(root: Path):
    (root / "app.py").write_text(
        APP + f'aws = "{AWS_KEY}"\nst = "{STRIPE_KEY}"\nwh = "{WHSEC}"\nrz = "{RZP_KEY}"\n',
        encoding="utf-8",
    )
    (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(WF, encoding="utf-8")
    (root / ".gitleaksignore").write_text("dummy\n", encoding="utf-8")
    (root / "node_modules").mkdir(exist_ok=True)
    (root / "node_modules" / "x.js").write_text("eval(a)\n", encoding="utf-8")


def run_script(script: str, *args: str):
    return subprocess.run(
        [sys.executable, str(S / script), *args],
        capture_output=True,
        text=True,
    )


class CommonAndHostileInputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name, "repo")
        self.root.mkdir()
        make_repo(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_symlink_refused_in_walk_and_safe_resolve(self):
        # Always verify symlink-refusal logic cross-platform (including Windows without Developer Mode).
        (self.root / "sym.py").write_text("x = 1\n", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def fake_is_symlink(p):
            return p.name == "sym.py" or orig_is_symlink(p)

        with mock.patch.object(Path, "is_symlink", fake_is_symlink):
            files, skipped, _ = common.walk(self.root)
            self.assertIn({"path": "sym.py", "reason": "symlink"}, skipped)
            self.assertNotIn("sym.py", [f["path"] for f in files])
            self.assertIsNone(common.safe_resolve(self.root, "sym.py"))

    def test_real_os_symlink_if_supported(self):
        link = self.root / "real_link.py"
        try:
            os.symlink(str(self.root / "app.py"), str(link))
        except OSError as e:
            self.skipTest(f"OS does not allow creating symlinks here: {e}")
        _, skipped, _ = common.walk(self.root)
        self.assertIn({"path": "real_link.py", "reason": "symlink"}, skipped)

    def test_path_traversal_blocked(self):
        self.assertIsNone(common.safe_resolve(self.root, "../../etc/passwd"))
        self.assertIsNone(common.safe_resolve(self.root, str(self.root / "app.py")))
        with self.assertRaises(ValueError):
            common.read_lines(self.root, "../outside.py")

    def test_huge_line_oversized_file_and_binary(self):
        (self.root / "long.py").write_text("a = '" + ("x" * 2500) + "'\n", encoding="utf-8")
        (self.root / "huge.py").write_bytes(b"a = 1\n" * 200_000)
        (self.root / "bin.py").write_bytes(b"\x00\x01\x02hello")
        (self.root / "bad.py").write_text("def broken(:\n", encoding="utf-8")

        res = scan.scan(self.root)
        self.assertIn("long.py:1", res["lines_not_scanned"])
        self.assertIn({"path": "huge.py", "reason": "over 1 MB"}, res["skipped"])
        self.assertIn({"path": "bin.py", "reason": "binary"}, res["skipped"])
        self.assertTrue(any("bad.py" in e for e in res["ast_errors"]))

    def test_strict_json_rejects_malformed_duplicate_deep_and_large(self):
        with self.assertRaises(ValueError):
            common.strict_json_loads("{bad json")
        with self.assertRaises(ValueError):
            common.strict_json_loads('{"a": 1, "a": 2}')
        deep = "[" * 70 + "0" + "]" * 70
        with self.assertRaises(ValueError):
            common.strict_json_loads(deep)
        with self.assertRaises(ValueError):
            common.strict_json_loads('"' + "a" * 100 + '"', max_bytes=50)

    def test_secret_redaction_covers_payment_and_cloud_keys(self):
        sample = f"aws={AWS_KEY} stripe={STRIPE_KEY} wh={WHSEC} rzp={RZP_KEY}"
        red = common.redact_text(sample)
        for sec in (AWS_KEY, STRIPE_KEY, WHSEC, RZP_KEY):
            self.assertNotIn(sec, red)
        self.assertIn("[REDACTED:stripe-live-key]", red)
        self.assertIn("[REDACTED:razorpay-live-key]", red)
        self.assertIn("[REDACTED:stripe-webhook-secret]", red)
        # Placeholder secrets must not trigger false positives
        self.assertEqual(common.find_secrets('API_KEY = "your_example_placeholder_key"'), [])


class ScanAndGitSecrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name, "repo")
        self.root.mkdir()
        make_repo(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_regex_and_ast_leads_plus_redaction(self):
        res = scan.scan(self.root)
        rules = {lead["rule"] for lead in res["leads"]}
        expected = {
            "ast-sql-dynamic", "ast-cmd-shell", "ast-tls-off", "ast-yaml-unsafe",
            "ast-silent-except", "ast-missing-auth-sibling", "ast-fail-open",
            "unsafe-deserialize", "fallback-secret",
            "secret-aws-access-key", "secret-stripe-live-key",
            "secret-stripe-webhook-secret", "secret-razorpay-live-key",
            "payment-client-amount", "gha-prt", "gha-injection", "gha-unpinned",
        }
        for r in expected:
            self.assertIn(r, rules)
        dumped = json.dumps(res)
        for sec in (AWS_KEY, STRIPE_KEY, WHSEC, RZP_KEY, DEV_SECRET):
            self.assertNotIn(sec, dumped)
        self.assertIn(".gitleaksignore", res["ignore_files"])
        self.assertNotIn("node_modules/x.js", [lead["file"] for lead in res["leads"]])

    def test_staged_and_git_history_secret_scans(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "t@example.test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "Tester"], check=True)
        env_file = self.root / ".env.prod"
        env_file.write_text(f"STRIPE_KEY={STRIPE_KEY}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", ".env.prod"], check=True)

        p = run_script("scan.py", str(self.root), "--staged")
        self.assertEqual(p.returncode, 1)
        self.assertNotIn(STRIPE_KEY, p.stdout + p.stderr)
        self.assertIn("sensitive-file-committed", p.stdout)
        self.assertIn("secret-stripe-live-key", p.stdout)

        # Commit it, remove it in HEAD, and confirm --git-history still catches it without printing it.
        subprocess.run(["git", "-C", str(self.root), "commit", "-q", "-m", "add env"], check=True)
        subprocess.run(["git", "-C", str(self.root), "rm", "-q", ".env.prod"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-q", "-m", "remove env"], check=True)

        hist = scan.scan_git_history(self.root, 10)
        self.assertEqual(hist["status"], "ran")
        self.assertTrue(any(lead["rule"] == "secret-stripe-live-key" for lead in hist["leads"]))
        self.assertNotIn(STRIPE_KEY, json.dumps(hist))

    def test_external_redacts_errors_and_never_reports_missing_as_clean(self):
        out = Path(self.tmp.name, "out")
        out.mkdir()
        fake_proc = subprocess.CompletedProcess(
            args=["gitleaks"], returncode=2, stdout="", stderr=f"fatal leak {STRIPE_KEY}"
        )
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/gitleaks" if name == "gitleaks" else None):
            with mock.patch("subprocess.run", return_value=fake_proc):
                st = scan.external(self.root, out, online=False)
        self.assertTrue(st["gitleaks"].startswith("FAILED exit 2"))
        self.assertNotIn(STRIPE_KEY, st["gitleaks"])
        self.assertEqual(st["semgrep"], "skipped: needs --online")
        self.assertEqual(st["codeql"], "not installed")

        # osv-scanner exit 128 with "No package sources found" should not be reported as FAILED
        osv_empty = subprocess.CompletedProcess(
            args=["osv-scanner"], returncode=128, stdout="No package sources found\n", stderr=""
        )
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/bin/osv-scanner" if name == "osv-scanner" else None):
            with mock.patch("subprocess.run", return_value=osv_empty):
                st2 = scan.external(self.root, out, online=True)
        self.assertEqual(st2["osv-scanner"], "ran (no package sources/lockfiles found)")

    def test_print_hook_template(self):
        p = run_script("scan.py", "--print-hook")
        self.assertEqual(p.returncode, 0)
        self.assertIn("--staged", p.stdout)


class InventoryAndReportGates(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name, "repo")
        self.root.mkdir()
        self.out = Path(self.tmp.name, "out")
        make_repo(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_inventory_baseline_resume_and_budget(self):
        o, r = str(self.out), str(self.root)
        self.assertEqual(run_script("inventory.py", r, "--out", o).returncode, 0)
        self.assertNotEqual(run_script("inventory.py", r, "--out", o).returncode, 0)

        ledger = json.loads((self.out / "coverage.json").read_text(encoding="utf-8"))
        for u in ledger["units"]:
            u.update(status="reviewed", checked=["app.py:1-30 checked auth and SQL"])
        (self.out / "coverage.json").write_text(json.dumps(ledger), encoding="utf-8")

        # Baseline carries unchanged reviewed units
        out2 = Path(self.tmp.name, "out2")
        self.assertEqual(
            run_script("inventory.py", r, "--out", str(out2), "--baseline", str(self.out / "coverage.json")).returncode,
            0,
        )
        l2 = json.loads((out2 / "coverage.json").read_text(encoding="utf-8"))
        self.assertEqual(l2["meta"]["carried_from_prior"], len(l2["units"]))

        # Modifying a file invalidates only that file's carry-over and reopens it on --resume
        (self.root / "app.py").write_text("x = 1\n", encoding="utf-8")
        self.assertEqual(run_script("inventory.py", r, "--out", o, "--resume").returncode, 0)
        l3 = json.loads((self.out / "coverage.json").read_text(encoding="utf-8"))
        statuses = {u["files"][0]: u["status"] for u in l3["units"]}
        self.assertEqual(statuses["app.py"], "pending")

        # Budget marks remaining pending units deferred
        out3 = Path(self.tmp.name, "out3")
        (self.root / "extra.py").write_text("def a(): pass\n", encoding="utf-8")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "more.py").write_text("def b(): pass\n", encoding="utf-8")
        self.assertEqual(run_script("inventory.py", r, "--out", str(out3), "--budget", "1").returncode, 0)
        l4 = json.loads((out3 / "coverage.json").read_text(encoding="utf-8"))
        self.assertEqual(sum(u["status"] == "pending" for u in l4["units"]), 1)
        self.assertTrue(any("budget_limit" in u["note"] for u in l4["units"] if u["status"] == "deferred"))

    def test_report_gates_evidence_staleness_and_secret_rejection(self):
        o, r = str(self.out), str(self.root)
        run_script("inventory.py", r, "--out", o)
        # Missing 'test' field must be rejected
        incomplete_finding = {
            "id": "F1", "title": "SQL injection", "status": "confirmed", "severity": "high",
            "file": "app.py", "line": 7, "attacker": "anonymous", "impact": "reads all users",
            "trace": ["app.py:4", "app.py:7"], "evidence": "f-string SQL", "refutation": "no guard",
            "fix": "bind parameters",
        }
        (self.out / "findings.json").write_text(json.dumps([incomplete_finding]), encoding="utf-8")
        self.assertIn("missing 'test'", run_script("report.py", "--out", o).stderr)

        # Raw secret inside findings.json must be rejected
        bad_secret = {**incomplete_finding, "test": "send quote", "evidence": f"found {STRIPE_KEY}"}
        (self.out / "findings.json").write_text(json.dumps([bad_secret]), encoding="utf-8")
        self.assertIn("raw secret", run_script("report.py", "--out", o).stderr)

        # Valid finding, but bare filler "ok" in ledger checked must fail with exit 2
        good_finding = {**incomplete_finding, "test": "send quote returns 400"}
        (self.out / "findings.json").write_text(json.dumps([good_finding]), encoding="utf-8")
        ledger = json.loads((self.out / "coverage.json").read_text(encoding="utf-8"))
        for u in ledger["units"]:
            u.update(status="reviewed", checked=["ok"])
        (self.out / "coverage.json").write_text(json.dumps(ledger), encoding="utf-8")
        p = run_script("report.py", "--out", o)
        self.assertEqual(p.returncode, 2)
        self.assertIn("WEAK EVIDENCE", p.stderr)

        # Concrete evidence passes
        for u in ledger["units"]:
            u.update(status="reviewed", checked=["app.py:4-37 checked SQL/auth/secrets"])
        (self.out / "coverage.json").write_text(json.dumps(ledger), encoding="utf-8")
        self.assertEqual(run_script("report.py", "--out", o).returncode, 0)
        self.assertEqual(run_script("report.py", "--out", o, "--fail-on", "high").returncode, 1)
        md = (self.out / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Fix F1 before shipping.", md)
        self.assertIn(".gitleaksignore", md)
        self.assertEqual(len(json.loads((self.out / "results.sarif").read_text())["runs"][0]["results"]), 1)

        # Changed and new files reopen the audit
        (self.root / "app.py").write_text("x = 1\n", encoding="utf-8")
        self.assertIn("CHANGED SINCE", run_script("report.py", "--out", o).stderr)
        (self.root / "new.py").write_text("y = 2\n", encoding="utf-8")
        self.assertIn("NEW FILE", run_script("report.py", "--out", o).stderr)

    def test_bad_findings_traversal_and_duplicate_json_keys(self):
        bad = [{"id": "F1", "title": "x", "status": "confirmed", "severity": "high",
                "file": "../../etc/passwd", "line": 1}]
        errs = "\n".join(report.check_findings(bad, self.root))
        self.assertIn("missing 'trace'", errs)
        self.assertIn("missing 'test'", errs)
        self.assertIn("not inside", errs)
        self.assertTrue(report.check_findings({}, self.root))


class FuzzScopeAndAnalyze(unittest.TestCase):
    def test_fuzz_scope_validation(self):
        scope = {"authorized_by": "T-1", "expires": "2027-01-01", "hosts": ["staging.example.test"], "max_rate": 10}
        day = datetime.date(2026, 12, 26)
        ok = fuzz.build(scope, "https://staging.example.test/FUZZ", "w.txt", today=day)
        self.assertEqual(ok[ok.index("-rate") + 1], "10")
        self.assertIn("-ac", ok)
        for url, rate in [
            ("https://evil.test/FUZZ", None),
            ("https://FUZZ.example.test/", None),
            ("https://staging.example.test@evil.test/FUZZ", None),
            ("https://staging.example.test/x", None),
            ("https://staging.example.test/FUZZ", 500),
            ("https://staging.example.test/FUZZ", 0),
        ]:
            with self.assertRaises(ValueError):
                fuzz.build(scope, url, "w.txt", rate, today=day)
        with self.assertRaises(ValueError):
            fuzz.build(scope, "https://staging.example.test/FUZZ", "w.txt", today=datetime.date(2028, 1, 1))
        with self.assertRaises(ValueError):
            fuzz.build({**scope, "hosts": ["*.example.test"]}, "https://staging.example.test/FUZZ", "w.txt", today=day)

    def test_fuzz_analyze_redacts_secrets(self):
        data = {
            "results": [
                {"status": 404, "length": 100, "url": "https://staging.example.test/nope"},
                {"status": 200, "length": 900, "url": f"https://staging.example.test/admin?key={STRIPE_KEY}"},
            ]
        }
        summary = fuzz.analyze_results(data)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["status_counts"], {200: 1, 404: 1})
        self.assertNotIn(STRIPE_KEY, json.dumps(summary))
        self.assertIn("[REDACTED:stripe-live-key]", json.dumps(summary))


if __name__ == "__main__":
    unittest.main()
