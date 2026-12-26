import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import align  # noqa: E402

PACK = "zz-guard-test"
CORE = """### [TST] 1-1
- Requirement: SECRET LICENSED WORDING.
- Verifiable-in-code: yes
- What to look for in code: encryption at rest
"""


class GuardrailTests(unittest.TestCase):
    def test_outputs_hold_hints_not_licensed_text_and_need_approval(self):
        std = align.standards
        pack, tmp = std.LIBS / PACK, Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(shutil.rmtree, pack, True)
        pack.mkdir(parents=True, exist_ok=True)
        (pack / "a.md").write_text(CORE, encoding="utf-8")
        (pack / "pack.json").write_text('{"id":"%s","name":"T","gates":{"all":"always"}}' % PACK, encoding="utf-8")
        project = tmp / "proj"
        project.mkdir()
        std.write_profile(project / std.rel_profile(PACK), PACK, project, ["all"],
                          [{"id": "1-1", "status": "applicable", "owner": "BE", "reason": "module pagos"}],
                          std.load_pack(PACK), "test")

        def run(*extra):
            return subprocess.run([sys.executable, str(ROOT / "guardrails.py"), "--project", str(project),
                                   "--out", str(tmp / "out"), *extra], capture_output=True, text=True, encoding="utf-8")
        self.assertNotEqual(run().returncode, 0)  # not approved
        r = run("--draft")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        text = (tmp / "out" / "DEV_REQUIREMENTS.md").read_text(encoding="utf-8")
        self.assertIn("encryption at rest", text)
        self.assertIn("module pagos", text)
        self.assertNotIn("SECRET LICENSED", text)
        flow = (tmp / "out" / "devsecops-gate.yml").read_text(encoding="utf-8")
        self.assertIn("devsecops_gate.py", flow)
        self.assertIn("${{ github.event.pull_request.base.sha }}", flow)
        self.assertTrue((tmp / "out" / "devsecops_gate.py").exists())

    def test_only_tags_in_tests_count(self):
        import req_tests
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "tests").mkdir()
        (d / "tests" / "test_a.py").write_text("# REQ asvs 1.2.4\n", encoding="utf-8")
        (d / "app.py").write_text("# REQ asvs 9.9.9\n", encoding="utf-8")
        wanted = [("asvs", "1.2.4"), ("asvs", "9.9.9")]
        self.assertEqual(req_tests.tags(d, wanted), {("asvs", "1.2.4")})
        laws = [("ecu-lopdp", i) for i in ("Art. 4", "Art. 40", "Art. 4 num. 1")]
        self.assertEqual(req_tests.covered(laws, "# REQ ecu-lopdp Art. 4."), {laws[0]})

    def test_failed_or_missing_scanner_blocks(self):
        import gate_new
        summary = {"tools_failed": {"semgrep": ""}, "tools_missing": {"gitleaks": "", "bandit": ""}}
        self.assertEqual(gate_new.scanner_problems(summary, {"bandit"}), ["semgrep failed", "bandit is not installed"])
        self.assertEqual(gate_new.scanner_problems({"tools_failed": {}, "tools_missing": {}}, {"semgrep"}), [])

    def test_gate_blocks_only_what_the_change_adds(self):
        import gate_new
        old = {"tool": "semgrep", "rule": "sqli", "file": "a.py", "line": 3, "severity": "high"}
        moved = {**old, "line": 30}
        secret = {"tool": "builtin-secrets", "rule": "password", "file": "b.py", "severity": "medium"}
        low = {"tool": "bandit", "rule": "x", "file": "c.py", "severity": "low"}
        self.assertEqual(gate_new.new_blockers([old], [moved, low]), [])
        self.assertEqual(gate_new.new_blockers([], [{**secret, "rule": "k (git history)"}]), [])
        self.assertEqual(gate_new.new_blockers([old], [moved, secret]), [secret])
        self.assertEqual(len(gate_new.new_blockers([old], [old, moved])), 1)  # a second one in the same file is new


if __name__ == "__main__":
    unittest.main()
