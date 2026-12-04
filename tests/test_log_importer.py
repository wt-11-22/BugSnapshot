import tempfile
import unittest
from pathlib import Path

from collector.log_importer import read_log_file, MAX_BYTES


class LogImporterTests(unittest.TestCase):
    def _read_bytes(self, raw, filename="sample.log"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / filename
            path.write_bytes(raw)
            return read_log_file(str(path))

    def test_reads_utf8_log(self):
        item = self._read_bytes("test error".encode("utf-8"))
        self.assertEqual(item["content"], "test error")
        self.assertEqual(item["name"], "sample.log")
        self.assertIn("UTF-8", item["encoding_note"])

    def test_reads_utf8_bom_log(self):
        item = self._read_bytes("日志错误".encode("utf-8-sig"))
        self.assertEqual(item["content"], "日志错误")
        self.assertIn("BOM", item["encoding_note"])

    def test_reads_gb18030_log(self):
        item = self._read_bytes("数据库连接失败".encode("gb18030"))
        self.assertEqual(item["content"], "数据库连接失败")
        self.assertIn("GB18030", item["encoding_note"])

    def test_reads_utf16_le_with_bom(self):
        item = self._read_bytes("Application Error".encode("utf-16"))
        self.assertEqual(item["content"], "Application Error")
        self.assertIn("UTF-16", item["encoding_note"])

    def test_reads_utf16_le_without_bom(self):
        item = self._read_bytes("Application Error".encode("utf-16-le"))
        self.assertEqual(item["content"], "Application Error")
        self.assertIn("无 BOM", item["encoding_note"])

    def test_reads_utf16_be_without_bom(self):
        item = self._read_bytes("Application Error".encode("utf-16-be"))
        self.assertEqual(item["content"], "Application Error")
        self.assertIn("UTF-16 BE", item["encoding_note"])

    def test_reads_chinese_utf16_le_without_bom(self):
        item = self._read_bytes("数据库连接失败".encode("utf-16-le"))
        self.assertEqual(item["content"], "数据库连接失败")
        self.assertIn("UTF-16 LE", item["encoding_note"])

    def test_reads_chinese_utf16_be_without_bom(self):
        item = self._read_bytes("数据库连接失败".encode("utf-16-be"))
        self.assertEqual(item["content"], "数据库连接失败")
        self.assertIn("UTF-16 BE", item["encoding_note"])

    def test_rejects_file_larger_than_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.log"
            path.write_bytes(b"x" * (MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                read_log_file(str(path))


if __name__ == "__main__":
    unittest.main()
