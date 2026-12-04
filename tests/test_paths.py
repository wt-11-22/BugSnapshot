import unittest
from pathlib import Path

from storage.paths import PROJECT_ROOT, DATA_DIR, REPORTS_DIR, DB_PATH


class ProjectPathsTests(unittest.TestCase):
    def test_data_paths_are_anchored_to_project_root(self):
        self.assertEqual(DATA_DIR, PROJECT_ROOT / "data")
        self.assertEqual(REPORTS_DIR, DATA_DIR / "reports")
        self.assertEqual(DB_PATH, DATA_DIR / "bugsnapshot.db")
        self.assertTrue((PROJECT_ROOT / "main.py").exists())


if __name__ == "__main__":
    unittest.main()
