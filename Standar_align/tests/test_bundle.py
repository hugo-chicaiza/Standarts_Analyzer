import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bundle


class BundleTests(unittest.TestCase):
    def test_round_trip_and_no_overwrite(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for rel in ("p/.devsecops/requirements/law-profile.md", "p/.devsecops/standards/cross.json",
                    "packs/law/pack.json", "packs/unused/pack.json", "libs/LAW/a.md"):
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(rel, encoding="utf-8")
        pairs = bundle.plan_export(d / "p", d / "packs", d / "libs")
        names = sorted(rel.as_posix() for _, rel in pairs)
        self.assertEqual(names, ["libraries/LAW/a.md", "packs/law/pack.json",
                                 "project/.devsecops/requirements/law-profile.md",
                                 "project/.devsecops/standards/cross.json"])
        self.assertEqual(bundle.copy_all([(s, d / "out" / r) for s, r in pairs]), (4, []))
        (d / "out" / names[0]).write_text("changed", encoding="utf-8")
        self.assertEqual(len(bundle.copy_all([(s, d / "out" / r) for s, r in pairs])[1]), 1)


if __name__ == "__main__":
    unittest.main()
