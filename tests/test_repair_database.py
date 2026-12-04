import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import storage.database as database


class RepairDatabaseTests(unittest.TestCase):
    def test_get_session_and_repair_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "repair.db"
            session = {
                "id": "SESSION_1",
                "started_at": "2026-12-01T08:00:00",
                "events": [],
                "logs": [],
            }
            plan = {"rule_id": "R004", "title": "清理 DNS 缓存", "risk": "低", "action": "flush_dns_cache"}
            result = {"success": True, "execution_status": "success", "verification_status": "pending_manual", "approved": True, "output": "done", "verification": "retest", "return_code": 0}

            with patch.object(database, "DB_PATH", test_db):
                database.save_session(session)
                loaded = database.get_session("SESSION_1")
                database.save_repair_record("SESSION_1", plan, result)
                records = database.list_repair_records("SESSION_1")

            self.assertEqual(loaded["id"], "SESSION_1")
            self.assertEqual(len(records), 1)
            self.assertTrue(records[0]["success"])
            self.assertEqual(records[0]["action"], "flush_dns_cache")
            self.assertEqual(records[0]["execution_status"], "success")
            self.assertEqual(records[0]["verification_status"], "pending_manual")

    def test_migrates_old_repair_table_without_losing_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "old.db"
            import sqlite3
            conn = sqlite3.connect(str(test_db))
            conn.execute("CREATE TABLE repair_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, created_at TEXT NOT NULL, rule_id TEXT, action TEXT, success INTEGER NOT NULL, payload TEXT NOT NULL)")
            conn.execute("INSERT INTO repair_actions (session_id, created_at, rule_id, action, success, payload) VALUES ('S1','2026-12-01','R004','flush_dns_cache',1,'{}')")
            conn.commit(); conn.close()
            with patch.object(database, "DB_PATH", test_db):
                records = database.list_repair_records("S1")
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["execution_status"], "success")
            self.assertEqual(records[0]["verification_status"], "unverified")

    def test_cancelled_attempt_is_saved_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            test_db = Path(tmp) / "cancel.db"
            plan = {"rule_id": "R004", "title": "清理 DNS 缓存", "risk": "低", "action": "flush_dns_cache"}
            result = {"success": False, "execution_status": "cancelled", "verification_status": "unverified", "approved": False, "output": "用户取消"}
            with patch.object(database, "DB_PATH", test_db):
                database.save_repair_record("S2", plan, result)
                record = database.list_repair_records("S2")[0]
            self.assertEqual(record["execution_status"], "cancelled")
            self.assertFalse(record["success"])


if __name__ == "__main__":
    unittest.main()
