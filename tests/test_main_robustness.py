"""程序入口健壮性测试。"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class MainRobustnessTests(unittest.TestCase):

    def test_write_crash_log_appends_to_data_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            # _write_crash_log 在函数内部从 storage.paths 导入 DATA_DIR，
            # 因此 patch 该模块的解析点即可。
            with mock.patch("storage.paths.DATA_DIR", data_dir):
                path = main._write_crash_log("Traceback ... test")

            self.assertIsNotNone(path)
            self.assertTrue(path.is_file())
            self.assertIn("Traceback ... test", path.read_text("utf-8"))

    def test_crash_log_never_raises(self):
        """即使无法写盘，也不能在崩溃处理路径中再次抛异常。"""
        with mock.patch(
            "storage.paths.DATA_DIR",
            Path("/invalid/path/that/cannot/be/created/\x00"),
        ):
            self.assertIsNone(main._write_crash_log("x"))


if __name__ == "__main__":
    unittest.main()
