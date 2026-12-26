import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import convert  # noqa: E402

PAGE1 = """REGISTRO OFICIAL
Considerando que el artículo 14 dice algo;
Art. 9.- cita en los considerandos.
CAPÍTULO I
Art. 1.- Objeto. Regula pagos.
Art. 40.- texto de otra ley citado aquí.
1"""
PAGE2 = """REGISTRO OFICIAL
Art. 2.- Las entidades cifrarán los datos.
Indice ................................ 4
Art. 4.- Registro de accesos.
DISPOSICIONES TRANSITORIAS
PRIMERA.- Plazo de seis meses.
DISPOSICIÓN FINAL. - Rige desde hoy.
DISPOSICIÓN DEROGATORIA
Se derogan las normas opuestas.
2"""


class ConvertTests(unittest.TestCase):
    def build(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        (d / "x.pdf").write_bytes(b"pdf")
        with mock.patch.object(convert, "pdf_pages", return_value=[PAGE1, PAGE2, PAGE1[:16], PAGE2[:16]]), \
                mock.patch("sys.stdout"):
            convert.cmd_build(d / "x.pdf", d / "lib", "LEY", "article", "")
        return d

    def test_units_quotes_and_coverage(self):
        d = self.build()
        blocks = convert.blocks_of(d / "lib")
        self.assertEqual(list(blocks), ["Art. 1", "Art. 2", "Art. 4", "Disposición Transitoria Primera",
                                        "Disposición Final", "Disposición Derogatoria"])
        self.assertIn("Art. 40.- texto de otra ley", blocks["Art. 1"][1])  # a quoted article is not a new unit
        self.assertNotIn("REGISTRO OFICIAL", "".join(b for _, b in blocks.values()))
        mapping = (d / "lib" / "MAPA.md").read_text(encoding="utf-8")
        self.assertIn("Art. 9.- cita", mapping)  # preamble is listed, not silently dropped
        self.assertIn("table of contents", mapping)

    def test_verify_rejects_reworded_text(self):
        d = self.build()
        def run():
            with mock.patch.object(convert, "pdf_pages", return_value=[PAGE1, PAGE2]), mock.patch("sys.stdout"):
                convert.cmd_verify(d / "x.pdf", d / "lib")
        run()
        f = next((d / "lib").glob("LEY-*.md"))
        f.write_text(f.read_text(encoding="utf-8").replace("cifrarán", "protegerán"), encoding="utf-8")
        with self.assertRaises(SystemExit):
            run()

    def test_line_map_must_account_for_every_line(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        (d / "x.pdf").write_bytes(b"pdf")
        page = "Tabla\nC01 rechazo por saldo\nC02 cuenta cerrada"

        def cut(data, name):
            (d / "map.json").write_text(json.dumps(data), encoding="utf-8")
            with mock.patch.object(convert, "pdf_pages", return_value=[page]), mock.patch("sys.stdout"):
                convert.cmd_cut(d / "x.pdf", d / "map.json", d / name, "COD", "")
        units = [{"id": "C01", "start": 2, "end": 2}, {"id": "C02", "start": 3, "end": 3}]
        with self.assertRaises(SystemExit):
            cut({"units": units[:1]}, "a")  # one line left out
        cut({"units": units, "excluded": [{"start": 1, "end": 1, "reason": "título"}]}, "b")
        self.assertIn("C02 cuenta cerrada", convert.blocks_of(d / "b")["C02"][1])

    def test_long_article_is_split_by_numeral(self):
        u = {"id": "Art. 1", "page": 1, "end": 1, "section": "", "lines": ["Art. 1.- Deberes:", "1. uno", "2. dos"]}
        self.assertEqual([x["id"] for x in convert.numbered_parts([u], 2)],
                         ["Art. 1 (encabezado)", "Art. 1 num. 1", "Art. 1 num. 2"])

    def test_enrich_and_apply(self):
        d = self.build()
        with mock.patch("sys.stdout"):
            convert.cmd_enrich(d / "lib", d / "work")
        (d / "work" / "answers").mkdir()
        ids = json.loads((d / "work" / "batches" / "001.ids.json").read_text(encoding="utf-8"))
        ans = [{"id": i, "verifiable": "none" if i == "Art. 1" else "yes", "look_for": "encryption"} for i in ids]
        (d / "work" / "answers" / "001.json").write_text(json.dumps(ans[:-1]), encoding="utf-8")
        with self.assertRaises(SystemExit):
            convert.cmd_apply(d / "work", d / "lib")
        (d / "work" / "answers" / "001.json").write_text(json.dumps(ans), encoding="utf-8")
        with mock.patch("sys.stdout"):
            convert.cmd_apply(d / "work", d / "lib")
        blocks = convert.blocks_of(d / "lib")
        self.assertIn("Verifiable-in-code: yes", blocks["Art. 2"][1])
        self.assertIn("Evidence if not code-verifiable: Ninguna:", blocks["Art. 1"][1])


if __name__ == "__main__":
    unittest.main()
