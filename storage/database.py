import json
import sqlite3

from storage.paths import DB_PATH


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        started_at TEXT,
        ended_at TEXT,
        fault_at TEXT,
        payload TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS repair_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        rule_id TEXT,
        action TEXT,
        success INTEGER NOT NULL,
        payload TEXT NOT NULL,
        execution_status TEXT NOT NULL DEFAULT 'unknown',
        verification_status TEXT NOT NULL DEFAULT 'unverified'
    )""")
    # 修复后自动复核记录：与修复动作分开保存，不改写历史审计。
    conn.execute("""CREATE TABLE IF NOT EXISTS verification_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        rule_id TEXT,
        action TEXT,
        suggested_status TEXT NOT NULL,
        payload TEXT NOT NULL
    )""")
    # 兼容用户已有数据库：只增加列，不删除、不重建历史记录。
    columns = {row[1] for row in conn.execute("PRAGMA table_info(repair_actions)").fetchall()}
    if "execution_status" not in columns:
        conn.execute("ALTER TABLE repair_actions ADD COLUMN execution_status TEXT NOT NULL DEFAULT 'unknown'")
        conn.execute("UPDATE repair_actions SET execution_status = CASE WHEN success = 1 THEN 'success' ELSE 'failed' END")
    if "verification_status" not in columns:
        conn.execute("ALTER TABLE repair_actions ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'unverified'")
    return conn


def save_session(session):
    conn = _connect()
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO sessions "
                "(id, started_at, ended_at, fault_at, payload) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    session["id"],
                    session["started_at"],
                    session.get("ended_at"),
                    session.get("fault_at"),
                    json.dumps(session, ensure_ascii=False)
                )
            )
    finally:
        conn.close()


def list_sessions():
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, started_at FROM sessions ORDER BY started_at DESC"
        ).fetchall()
    finally:
        conn.close()

    return [
        {"id": row[0], "started_at": row[1]}
        for row in rows
    ]


def get_session(session_id):
    """读取一条历史诊断任务的完整数据。"""
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT payload FROM sessions WHERE id = ?",
            (session_id,)
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return None

    try:
        payload = json.loads(row[0])
    except (TypeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def save_repair_record(session_id, plan, result):
    """追加修复审计记录，区分执行状态和故障验证状态。"""
    from datetime import datetime

    execution_status = result.get("execution_status")
    if execution_status not in ("success", "failed", "cancelled"):
        execution_status = "success" if result.get("success") else "failed"
    verification_status = result.get("verification_status", "unverified")
    if verification_status not in ("resolved", "unresolved", "pending_manual", "verification_failed", "unverified"):
        verification_status = "unverified"

    payload = {
        "plan_title": plan.get("title", ""),
        "risk": plan.get("risk", ""),
        "action": plan.get("action"),
        "output": str(result.get("output", ""))[:3000],
        "verification": result.get("verification", ""),
        "return_code": result.get("return_code"),
        "approved": bool(result.get("approved", False)),
        "execution_status": execution_status,
        "verification_status": verification_status,
    }

    conn = _connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO repair_actions "
                "(session_id, created_at, rule_id, action, success, payload, execution_status, verification_status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(session_id), datetime.now().isoformat(timespec="seconds"),
                    str(plan.get("rule_id", "")), str(plan.get("action", "")),
                    1 if execution_status == "success" else 0,
                    json.dumps(payload, ensure_ascii=False), execution_status, verification_status,
                )
            )
    finally:
        conn.close()


def list_repair_records(session_id=None):
    """读取修复审计记录，按时间倒序返回。"""
    conn = _connect()
    try:
        if session_id is None:
            rows = conn.execute(
                "SELECT id, session_id, created_at, rule_id, action, success, payload, execution_status, verification_status "
                "FROM repair_actions ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, session_id, created_at, rule_id, action, success, payload, execution_status, verification_status "
                "FROM repair_actions WHERE session_id = ? ORDER BY id DESC",
                (str(session_id),)
            ).fetchall()
    finally:
        conn.close()

    records = []
    for row in rows:
        try:
            payload = json.loads(row[6])
        except (TypeError, ValueError):
            payload = {}
        records.append({
            "id": row[0],
            "session_id": row[1],
            "created_at": row[2],
            "rule_id": row[3],
            "action": row[4],
            "success": bool(row[5]),
            "payload": payload,
            "execution_status": row[7] if len(row) > 7 else ("success" if row[5] else "failed"),
            "verification_status": row[8] if len(row) > 8 else "unverified",
        })
    return records


def save_verification_check(session_id, plan, result):
    """保存一次修复后自动复核结果，作为建议而非最终结论。"""
    from datetime import datetime

    from repair.verifier import VALID_SUGGESTED_STATUSES

    suggested = result.get("suggested_status")
    if suggested not in VALID_SUGGESTED_STATUSES:
        suggested = "inconclusive"

    # 证据明细可能较大，落库时压缩，只保留摘要与统计。
    payload = {
        "plan_title": plan.get("title", ""),
        "rule_id": result.get("rule_id", ""),
        "suggested_status": suggested,
        "reason": str(result.get("reason", "")),
        "notice": str(result.get("notice", "")),
        "baseline_count": result.get("baseline_count", 0),
        "after_count": result.get("after_count", 0),
        "after_data_count": result.get("after_data_count", 0),
        "confirmed_by_user": bool(result.get("confirmed_by_user", False)),
        "user_status": str(result.get("user_status", "")),
    }

    conn = _connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO verification_checks "
                "(session_id, created_at, rule_id, action, suggested_status, payload) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    str(session_id),
                    datetime.now().isoformat(timespec="seconds"),
                    str(result.get("rule_id", plan.get("rule_id", ""))),
                    str(plan.get("action", "")),
                    suggested,
                    json.dumps(payload, ensure_ascii=False),
                )
            )
    finally:
        conn.close()


def list_verification_checks(session_id=None):
    """读取修复后复核记录，按时间倒序返回。"""
    conn = _connect()
    try:
        if session_id is None:
            rows = conn.execute(
                "SELECT id, session_id, created_at, rule_id, action, suggested_status, payload "
                "FROM verification_checks ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, session_id, created_at, rule_id, action, suggested_status, payload "
                "FROM verification_checks WHERE session_id = ? ORDER BY id DESC",
                (str(session_id),)
            ).fetchall()
    finally:
        conn.close()

    checks = []
    for row in rows:
        try:
            payload = json.loads(row[6])
        except (TypeError, ValueError):
            payload = {}
        checks.append({
            "id": row[0],
            "session_id": row[1],
            "created_at": row[2],
            "rule_id": row[3],
            "action": row[4],
            "suggested_status": row[5],
            "payload": payload,
        })
    return checks
