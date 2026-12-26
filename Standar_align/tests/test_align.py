import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import align  # noqa: E402

PACK = "zz-align-test"
CORE = """# t

### [TST] 1-1
- Requirement: Log access.
- Test requirements: check the log
- Verifiable-in-code: yes
Derived:
- Applicability-attributes: software-type=[all]

### [TST] 2-1
- Requirement: Set HTTP headers.
- Verifiable-in-code: yes
Derived:
- Applicability-attributes: software-type=[public]
"""


class AlignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pack = align.standards.LIBS / PACK
        shutil.rmtree(self.pack, ignore_errors=True)
        (self.tmp / "lib").mkdir()
        (self.tmp / "lib" / "TST-core.md").write_text(CORE, encoding="utf-8")
        self.run_tool("pack", self.tmp / "lib", PACK, "--prefix", "TST", "--gate", "public=public interface")
        (self.tmp / "ctx.md").write_text("# P\n## 1. Users\nStaff use the web app.\n", encoding="utf-8")
        self.work = self.tmp / "work"
        self.run_tool("init", self.work, PACK, "--context", self.tmp / "ctx.md")

    def tearDown(self):
        shutil.rmtree(self.pack, ignore_errors=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_tool(self, *args, ok=True):
        r = subprocess.run([sys.executable, str(ROOT / "align.py"), *map(str, args)], capture_output=True, text=True,
                           encoding="utf-8")
        self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def answer(self, *items):
        (self.work / "answers").mkdir(exist_ok=True)
        (self.work / "answers" / "001.json").write_text(json.dumps(list(items)), encoding="utf-8")

    def gate(self, answer):
        g = json.loads((self.work / "gates.json").read_text(encoding="utf-8"))
        g["public"]["answer"] = answer
        g["public"]["facts"] = ["H-001"] if answer == "no" else []
        (self.work / "gates.json").write_text(json.dumps(g), encoding="utf-8")

    def test_unanswered_gate_is_a_question_not_an_exclusion(self):
        out = self.run_tool("batches", self.work)
        self.assertIn("1 requirements for the model", out)
        self.assertIn("1 depend only on a gate", out)
        self.answer({"id": "1-1", "class": "applies", "facts": ["H-001"], "owner": "BE", "reason": "web module"})
        self.assertIn("missing_fact 1", self.run_tool("check", self.work))

    def test_changing_a_gate_only_asks_for_the_new_ids(self):
        self.run_tool("batches", self.work)
        self.answer({"id": "1-1", "class": "applies", "facts": ["H-001"], "owner": "BE", "reason": "web module"})
        self.gate("yes")
        out = self.run_tool("batches", self.work)
        self.assertIn("1 requirements for the model in 1 batches · 1 already answered", out)
        self.assertEqual(json.loads((self.work / "batches" / "001.ids.json").read_text()), ["2-1"])
        self.answer({"id": "2-1", "class": "missing_fact", "question": "Is there a public API?", "reason": "unknown"})
        self.run_tool("check", self.work)
        q = json.loads((self.work / "questions.json").read_text(encoding="utf-8"))
        q["Is there a public API?"]["reply"] = "yes"
        (self.work / "questions.json").write_text(json.dumps(q), encoding="utf-8")
        self.run_tool("batches", self.work)
        self.assertIn("H-002 [Respuesta del usuario] Is there a public API? -> yes",
                      (self.work / "batches" / "001.md").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((self.work / "batches" / "001.ids.json").read_text()), ["2-1"])

    def test_library_marked_scope_units_need_no_model(self):
        with (self.pack / "TST-core.md").open("a", encoding="utf-8") as f:
            f.write("\n### [TST] 3-1\n- Requirement: Definitions.\n- Evidence if not code-verifiable: Ninguna: definiciones\n")
        self.assertIn("1 informative", self.run_tool("batches", self.work))

    def test_excluding_gate_needs_a_fact(self):
        g = json.loads((self.work / "gates.json").read_text(encoding="utf-8"))
        g["public"]["answer"] = "no"
        (self.work / "gates.json").write_text(json.dumps(g), encoding="utf-8")
        self.assertIn("a 'no' needs", self.run_tool("batches", self.work, ok=False))
        self.gate("no")
        self.assertIn("1 depend only on a gate", self.run_tool("batches", self.work))

    def test_batch_holds_whole_block_and_facts(self):
        self.run_tool("batches", self.work)
        text = (self.work / "batches" / "001.md").read_text(encoding="utf-8")
        for part in ("check the log", "H-001 [1. Users] Staff use the web app."):
            self.assertIn(part, text)

    def test_check_rejects_uncited_and_invented(self):
        self.gate("yes")
        self.run_tool("batches", self.work)
        self.answer({"id": "1-1", "class": "not_applicable", "reason": "not needed here"},
                    {"id": "2-1", "class": "applies", "facts": ["H-999"], "owner": "BE"},
                    {"id": "9-9", "class": "applies"})
        out = self.run_tool("check", self.work, ok=False)
        for msg in ("1-1: not_applicable without a cited fact", "H-999 does not exist", "'9-9' was not asked"):
            self.assertIn(msg, out)
        self.run_tool("report", self.work, ok=False)

    def test_report_profile_and_compare(self):
        self.gate("yes")
        self.run_tool("batches", self.work)
        self.answer({"id": "1-1", "class": "applies", "facts": ["H-001"], "owner": "BE", "reason": "web module"},
                    {"id": "2-1", "class": "applies", "facts": ["H-001"], "owner": "FE", "reason": "front end"})
        self.run_tool("report", self.work)
        self.assertIn("Staff use the web app.", (self.work / "applicability.md").read_text(encoding="utf-8"))
        project = self.tmp / "proj"
        project.mkdir()
        self.assertIn("VALID", self.run_tool("profile", self.work, "--project", project))
        self.assertEqual(list(project.rglob("*")), [])  # the project is never written
        draft = self.work / f"{PACK}-profile.draft.md"
        old = self.tmp / "old.md"
        old.write_text(draft.read_text(encoding="utf-8").replace("| applicable | FE |", "| not_applicable |  |"),
                       encoding="utf-8")
        self.assertIn("2-1: here applies", self.run_tool("compare", self.work, "--profile", old))


if __name__ == "__main__":
    unittest.main()
