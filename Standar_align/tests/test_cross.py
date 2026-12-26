import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cross


class CrossTests(unittest.TestCase):
    def setUp(self):
        self.reqs = {"a:1": "Close idle sessions.", "b:1": "Close idle sessions after 15 minutes.", "b:2": "Keep logs."}
        self.asked = list(self.reqs)

    def merged(self, answer):
        return cross.merge(self.reqs, [(self.asked, answer)])

    def test_joined_requirements_need_the_strictest_version(self):
        check = [{"text": "x", "sources": ["a:1", "b:1"]}]
        self.assertTrue(self.merged([{"title": "idle", "checks": check}])[2])
        self.assertEqual(self.merged([{"title": "idle", "requirement": "15 min", "checks": check}])[2], [])

    def test_partial_overlap_does_not_pass_both(self):
        controls, _, errors = self.merged([{"title": "idle", "requirement": "15 min", "checks": [
            {"text": "cierra", "sources": ["a:1", "b:1"]}, {"text": "a los 15 min", "sources": ["b:1"]}]}])
        self.assertEqual(errors, [])
        result = cross.per_requirement({"controls": controls},
                                       {"CTL-0001.1": "pass", "CTL-0001.2": "fail"})
        self.assertEqual((result["a:1"], result["b:1"], result["b:2"]), ("pass", "fail", "unknown"))

    def test_nothing_lost_nothing_invented(self):
        controls, conflicts, errors = self.merged([{"conflict": ["a:1", "b:1"], "why": "x"}])
        self.assertEqual((len(controls), len(conflicts), errors), (3, 1, []))
        self.assertTrue(self.merged([{"title": "t", "checks": [{"text": "x", "sources": ["z:9"]}]}])[2])
        self.assertTrue(self.merged({"controls": []})[2])

    def test_only_applicable_requirements_are_crossed(self):
        d = Path(tempfile.mkdtemp())
        (d / ".devsecops" / "requirements").mkdir(parents=True)
        (d / ".devsecops" / "requirements" / "law-profile.md").write_text(
            "| id | status | owner |\n|---|---|---|\n| 1 | applicable | BE |\n| 2 | not_applicable | |\n", encoding="utf-8")
        got = cross.applicable({"LAW:1": "a", "LAW:2": "b"}, "x/law", d)
        self.assertEqual(list(got), ["LAW:1"])

    def test_loads_both_library_formats(self):
        d = Path(tempfile.mkdtemp()) / "lib"
        d.mkdir()
        (d / "a.md").write_text("- **7.1.1** [L2] Verify timeouts.\n", encoding="utf-8")
        (d / "b.md").write_text("### [SSS] 1-1\n- Requirement: Manage:\n  - one\n  - two\n- Source: x\n"
                                "### [SSLC] 1-1\n- Requirement: Other.\n", encoding="utf-8")
        self.assertEqual(cross.load([d]), {"lib:7.1.1": "[L2] Verify timeouts.", "SSS:1-1": "Manage:\n  - one\n  - two",
                                           "SSLC:1-1": "Other."})

    def test_reviewer_adds_what_was_left_out(self):
        controls, _, _ = self.merged([{"title": "idle", "requirement": "r", "checks": [{"text": "cierra", "sources": ["a:1", "b:1"]}]}])
        self.assertEqual(cross.add_missing(controls, [{"control": "CTL-0001", "source": "b:1", "text": "15 min"}]), [])
        result = cross.per_requirement({"controls": controls}, {"CTL-0001.1": "pass", "CTL-0001.2": "fail"})
        self.assertEqual((result["a:1"], result["b:1"]), ("pass", "fail"))
        self.assertTrue(cross.add_missing(controls, [{"control": "CTL-0001", "source": "b:2", "text": "x"}]))


if __name__ == "__main__":
    unittest.main()
