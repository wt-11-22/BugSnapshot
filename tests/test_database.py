import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import storage.database as database


class DatabaseTests(unittest.TestCase):
    def test_save_and_list_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "test.db"
            session = {
                "id": "TEST_001",
                "started_at": "2026-11-30T10:00:00",
                "ended_at": "2026-11-30T10:05:00",
                "fault_at": None,
                "events": [],
                "logs": [],
                "notes": []
            }

            with patch.object(database, "DB_PATH", test_db):
                database.save_session(session)
                records = database.list_sessions()

            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["id"], "TEST_001")
            self.assertEqual(records[0]["started_at"], session["started_at"])
            self.assertTrue(test_db.exists())

    def test_save_replaces_existing_session_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "test.db"
            first = {"id": "SAME", "started_at": "2026-11-30T10:00:00"}
            second = {"id": "SAME", "started_at": "2026-11-30T11:00:00"}

            with patch.object(database, "DB_PATH", test_db):
                database.save_session(first)
                database.save_session(second)
                records = database.list_sessions()

            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["started_at"], second["started_at"])


if __name__ == "__main__":
    unittest.main()
