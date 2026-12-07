"""修复后自动复核（Verification Loop）。

设计原则：
1. 复核只做"线索是否仍然存在"的对比，不声称已经证明故障根因。
2. 复用同一套本地规则引擎，避免引入第二套判断标准。
3. 输出的是"建议状态"，最终仍需用户人工确认。
4. 数据不足时诚实返回 inconclusive，不强行给出结论。
5. 纯逻辑模块，不依赖 GUI 和数据库，便于测试。

复核思路：
- 修复前：从历史诊断记录中取目标规则（如 R004）相关的异常线索作为基线。
- 修复后：采集修复动作执行之后新产生的 Windows 事件/程序日志，
  用同一规则引擎分析，检查目标规则的线索是否再次出现。
- 对比结论：
    resolved    —— 修复后有新数据，且目标规则线索不再出现
    unresolved  —— 修复后目标规则线索仍然出现
    inconclusive—— 没有足够的修复后数据用于判断
"""

from analysis.rule_engine import analyze_faults, parse_datetime


# 建议状态常量
SUGGESTED_RESOLVED = "resolved"
SUGGESTED_UNRESOLVED = "unresolved"
SUGGESTED_INCONCLUSIVE = "inconclusive"

VALID_SUGGESTED_STATUSES = (
    SUGGESTED_RESOLVED,
    SUGGESTED_UNRESOLVED,
    SUGGESTED_INCONCLUSIVE,
)


def extract_baseline(findings, rule_id):
    """从修复前的诊断线索中提取目标规则相关的基线。

    参数：
        findings: analyze_faults 返回的线索列表。
        rule_id: 修复动作对应的规则编号（如 "R004"）。

    返回：
        目标规则相关的线索列表（保留原始结构）。
    """
    target = str(rule_id or "").strip().upper()

    if not target:
        return []

    baseline = [
        item for item in (findings or [])
        if isinstance(item, dict)
        and str(item.get("rule_id", "")).strip().upper() == target
    ]

    return baseline


def analyze_after(session_events, after_log_records, fault_at, after_since):
    """分析修复后新采集的数据。

    参数：
        session_events: 修复后采集的 Windows 事件列表。
        after_log_records: 修复后采集并解析的程序日志记录。
        fault_at: 原始故障时间（用于规则引擎的时间关联）。
        after_since: 修复执行时间；只统计该时间之后的记录。

    返回：
        (有效记录数, 修复后 findings 列表)
    """
    since = parse_datetime(after_since)

    filtered_events = []
    for event in session_events or []:
        if not isinstance(event, dict):
            continue
        if since is None:
            filtered_events.append(event)
            continue
        event_dt = parse_datetime(event.get("time"))
        # 无法解析时间的事件保留，交由规则引擎处理；有时间的按修复时刻过滤。
        if event_dt is None or event_dt >= since:
            filtered_events.append(event)

    filtered_logs = []
    for record in after_log_records or []:
        if not isinstance(record, dict):
            continue
        if since is None:
            filtered_logs.append(record)
            continue
        record_dt = parse_datetime(
            record.get("datetime") or record.get("time")
        )
        if record_dt is None or record_dt >= since:
            filtered_logs.append(record)

    findings = analyze_faults(
        filtered_events,
        filtered_logs,
        fault_at,
    )

    return len(filtered_events) + len(filtered_logs), findings


def compare_verification(baseline, after_findings, rule_id):
    """对比修复前后线索，给出复核建议。

    返回字典包含：
        suggested_status: resolved / unresolved / inconclusive
        baseline_count: 修复前目标线索数量
        after_count: 修复后目标线索数量
        reason: 人类可读的判断依据
        notice: 免责说明
    """
    target = str(rule_id or "").strip().upper()
    baseline_count = len(baseline or [])
    after_matches = [
        item for item in (after_findings or [])
        if isinstance(item, dict)
        and str(item.get("rule_id", "")).strip().upper() == target
    ]
    after_count = len(after_matches)

    notice = (
        "本复核仅比较修复前后是否再次出现同类异常线索，"
        "不能单独证明故障根因已消除，请结合原始证据人工确认。"
    )

    if baseline_count == 0:
        return {
            "suggested_status": SUGGESTED_INCONCLUSIVE,
            "baseline_count": 0,
            "after_count": after_count,
            "reason": (
                "修复前诊断记录中没有找到目标规则（{}）的线索，"
                "无法建立复核基线。".format(target or "未指定")
            ),
            "notice": notice,
        }

    if after_count > 0:
        return {
            "suggested_status": SUGGESTED_UNRESOLVED,
            "baseline_count": baseline_count,
            "after_count": after_count,
            "reason": (
                "修复后新采集的数据中仍出现 {} 条规则 {} 的异常线索，"
                "建议继续排查，不要认定故障已解决。".format(
                    after_count, target
                )
            ),
            "notice": notice,
        }

    return {
        "suggested_status": SUGGESTED_RESOLVED,
        "baseline_count": baseline_count,
        "after_count": 0,
        "reason": (
            "修复前存在 {} 条规则 {} 的异常线索；"
            "修复后新采集的数据中未再出现同类线索。"
            "这只是一个积极信号，仍需人工验证原始故障。".format(
                baseline_count, target
            )
        ),
        "notice": notice,
    }


def build_verification(session, plan, after_events, after_log_records, after_since):
    """完整复核入口：组合基线提取、修复后分析与对比三步。

    参数：
        session: 历史诊断任务字典。
        plan: 修复方案字典（需含 rule_id）。
        after_events: 修复后新采集的 Windows 事件。
        after_log_records: 修复后新采集并解析的程序日志。
        after_since: 修复执行时间。

    返回：
        复核结果字典（含 suggested_status / reason / evidence 等）。
    """
    from report.generator import parse_log_lines

    rule_id = str(plan.get("rule_id", "")).strip().upper()

    # 修复前基线：用原始任务数据重新跑一遍规则引擎得到线索。
    original_logs = session.get("logs", []) or []
    original_log_records, _ = parse_log_lines(original_logs)
    before_findings = analyze_faults(
        session.get("events", []) or [],
        original_log_records,
        session.get("fault_at"),
    )
    baseline = extract_baseline(before_findings, rule_id)

    # 修复后数据可能传入的是原始日志字典，也可能是已解析记录。
    normalized_after_logs = []
    for item in after_log_records or []:
        if isinstance(item, dict) and "content" in item:
            parsed, _ = parse_log_lines([item])
            normalized_after_logs.extend(parsed)
        elif isinstance(item, dict):
            normalized_after_logs.append(item)

    data_count, after_findings = analyze_after(
        after_events,
        normalized_after_logs,
        session.get("fault_at"),
        after_since,
    )

    result = compare_verification(baseline, after_findings, rule_id)
    result.update({
        "rule_id": rule_id,
        "plan_title": plan.get("title", ""),
        "after_data_count": data_count,
        "evidence": {
            "before_findings": baseline,
            "after_findings": after_findings,
        },
    })

    # 修复后没有采集到任何新数据时，不能判定为已解决。
    if data_count == 0 and result["suggested_status"] == SUGGESTED_RESOLVED:
        result["suggested_status"] = SUGGESTED_INCONCLUSIVE
        result["reason"] = (
            "修复后没有采集到可用于复核的新事件或日志，"
            "无法判断目标线索是否消失，请人工验证。"
        )

    return result
