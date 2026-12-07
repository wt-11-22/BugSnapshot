"""诊断包 ZIP 导出测试。"""

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from export.zip_exporter import create_diagnostic_zip


class ZipExporterTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_creates_expected_members(self):
        html = self.root / "report.html"
        html.write_text("<html>report</html>", encoding="utf-8")
        target = self.root / "out" / "package.zip"

        result = create_diagnostic_zip(
            {"id": "session-1", "events": []}, html, target
        )

        self.assertEqual(result, target)
        self.assertTrue(target.is_file())
        with zipfile.ZipFile(str(target)) as archive:
            self.assertEqual(
                set(archive.namelist()),
                {"report.html", "diagnostic.json", "README.txt"},
            )

    def test_diagnostic_json_keeps_unicode(self):
        html = self.root / "report.html"
        html.write_text("<html></html>", encoding="utf-8")
        target = self.root / "package.zip"

        create_diagnostic_zip(
            {"id": "s1", "notes": ["中文备注"]}, html, target
        )

        with zipfile.ZipFile(str(target)) as archive:
            payload = json.loads(archive.read("diagnostic.json"))
        self.assertEqual(payload["notes"], ["中文备注"])

    def test_rejects_missing_html(self):
        target = self.root / "package.zip"
        with self.assertRaises(FileNotFoundError):
            create_diagnostic_zip(
                {"id": "s1"}, self.root / "none.html", target
            )

    def test_rejects_non_dict_session(self):
        html = self.root / "report.html"
        html.write_text("<html></html>", encoding="utf-8")
        with self.assertRaises(TypeError):
            create_diagnostic_zip(
                ["not", "a", "dict"], html, self.root / "p.zip"
            )


if __name__ == "__main__":
    unittest.main()
