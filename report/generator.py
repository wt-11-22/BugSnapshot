
from pathlib import Path
from html import escape
from datetime import datetime
from collections import defaultdict
import re

# 接入新的本地故障规则引擎
from analysis.rule_engine import (
    analyze_faults as analyze_faults_with_rules,
    analyze_correlations,
    parse_datetime as normalize_datetime,
    is_ignored_known_r001_event
)
from report.interactive import (
    INTERACTIVE_CSS,
    INTERACTIVE_JS,
    build_nav,
    build_toolbar,
    build_backtop,
    build_correlation_graph,
)


# =========================================================
# 一、时间处理
# =========================================================

def parse_time(value):
    """将常见时间字符串转换为本地时间 datetime。"""

    if not value:
        return None

    # 统一使用规则引擎的时区处理，避免报告时间线和规则分析结果不一致。
    dt = normalize_datetime(value)
    if dt is not None:
        return dt

    # 保留原有的非 ISO 时间格式兼容能力。
    value = str(value).strip()
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    )

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue

    return None


def format_delta(seconds):
    """将时间差转换为易读文本。"""

    seconds = int(abs(seconds))

    if seconds < 60:
        return "{} 秒".format(seconds)

    minutes, remaining_seconds = divmod(seconds, 60)

    if minutes < 60:
        return "{} 分 {} 秒".format(
            minutes,
            remaining_seconds
        )

    hours, remaining_minutes = divmod(minutes, 60)

    return "{} 小时 {} 分".format(
        hours,
        remaining_minutes
    )


def relation_to_fault(dt, fault_dt):
    """计算记录与故障时间的关系。"""

    if fault_dt is None:
        return "未标记故障时间"

    seconds = (dt - fault_dt).total_seconds()

    if seconds < 0:
        return "故障前 {}".format(format_delta(seconds))

    if seconds > 0:
        return "故障后 {}".format(format_delta(seconds))

    return "故障时刻"


def format_datetime(dt):
    """格式化 datetime。"""

    if dt is None:
        return "未知"

    if not isinstance(dt, datetime):
        dt = parse_time(dt)

    if dt is None:
        return "未知"

    return dt.strftime("%Y-%m-%d %H:%M:%S")


# =========================================================
# 二、程序日志解析
# =========================================================

def parse_log_lines(logs):

    records = []
    unparsed_count = 0

    pattern = re.compile(
        r"^\s*\[?(\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+(.*)$",
        re.IGNORECASE
    )

    for log in logs:

        name = str(log.get("name", "log"))
        content = str(log.get("content", ""))

        for line_number, line in enumerate(
            content.splitlines(), 1
        ):

            match = pattern.match(line)

            if not match:
                if line.strip():
                    unparsed_count += 1
                continue

            dt = parse_time(match.group(1))

            if dt is None:
                unparsed_count += 1
                continue

            remainder = match.group(2).strip()

            level_match = re.match(
                r"^(DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\b",
                remainder,
                re.IGNORECASE
            )

            if level_match:
                level = level_match.group(1).upper()
                message = remainder[level_match.end():].strip()
            else:
                level = "未知"
                message = remainder

            records.append({
                "datetime": dt,
                "time": dt.strftime("%Y-%m-%d %H:%M:%S"),
                "type": "程序日志",
                "source": name,
                "level": level,
                "message": message,
                "detail": "第 {} 行".format(line_number)
            })

    return records, unparsed_count


# =========================================================
# 三、异常识别与排查建议
# =========================================================

def get_level_type(level):
    """判断日志级别属于错误、警告还是普通信息。"""

    value = str(level).strip().lower()

    error_levels = (
        "error",
        "critical",
        "fatal",
        "错误",
        "严重",
        "严重错误"
    )

    warning_levels = (
        "warning",
        "warn",
        "警告"
    )

    if any(x in value for x in error_levels):
        return "错误"

    if any(x in value for x in warning_levels):
        return "警告"

    return "其他"


def get_recommendation(message, source):
    """保留原有排查建议函数，供旧代码兼容使用。"""

    text = (str(message) + " " + str(source)).lower()

    if (
        "服务启动失败" in text
        or "找不到指定的路径" in text
        or "the system cannot find the path" in text
    ):
        return (
            "检查相关 Windows 服务的程序路径、驱动文件是否存在，"
            "以及软件安装目录是否发生变化。"
            "建议优先使用软件官方修复工具或联系管理员，"
            "不要直接删除驱动或修改安全软件配置。"
        )

    if (
        "timeout" in text
        or "超时" in text
    ):
        return (
            "检查网络连接、服务响应时间、数据库响应情况，"
            "并查看是否存在资源占用过高的情况。"
        )

    if (
        "database" in text
        or "数据库" in text
        or "connection" in text
        or "连接失败" in text
    ):
        return (
            "检查数据库服务状态、连接地址、网络连通性和连接配置。"
        )

    if (
        "memory" in text
        or "内存" in text
        or "out of memory" in text
    ):
        return (
            "检查程序内存占用、系统可用内存和是否存在内存泄漏。"
        )

    if (
        "disk" in text
        or "磁盘" in text
        or "space" in text
    ):
        return (
            "检查磁盘剩余空间、磁盘读写状态和相关目录权限。"
        )

    return (
        "查看该异常对应的原始日志、上下游操作和相关系统事件，"
        "结合故障发生前后的变化进一步排查。"
    )


def build_time_evidence(times, fault_dt):
    """生成时间关联说明，不推断因果关系。"""

    if fault_dt is None:
        return "未标记故障时间，无法计算时间关联"

    before = any(
        0 <= (fault_dt - dt).total_seconds() <= 600
        for dt in times
    )

    after = any(
        0 <= (dt - fault_dt).total_seconds() <= 600
        for dt in times
    )

    if before and after:
        return "故障前后 10 分钟内均有记录"

    if before:
        return "故障前 10 分钟内出现"

    if after:
        return "故障后 10 分钟内出现"

    return "未发现故障前后 10 分钟内的记录"


# =========================================================
# 四、旧版自动故障分析（保留兼容）
# =========================================================

def analyze_faults(events, log_records, fault_dt):
    """
    保留旧版分析函数，供兼容使用。

    新报告实际调用的是：
    analyze_faults_with_rules()
    """

    findings = []

    groups = defaultdict(list)

    for event in events:

        if is_ignored_known_r001_event(event):
            continue

        key = (
            str(event.get("source", "")),
            str(event.get("event_id", "")),
            str(event.get("log", ""))
        )

        groups[key].append(event)

    for key, items in groups.items():

        source, event_id, log_name = key

        levels = [
            get_level_type(item.get("level", ""))
            for item in items
        ]

        has_error = "错误" in levels
        has_warning = "警告" in levels

        if not has_error and not has_warning:
            continue

        times = []

        for item in items:

            dt = parse_time(item.get("time"))

            if dt is not None:
                times.append(dt)

        if not times:
            continue

        first_time = min(times)
        last_time = max(times)
        count = len(items)

        time_evidence = build_time_evidence(
            times,
            fault_dt
        )

        if fault_dt is not None:

            nearest_seconds = min(
                abs((dt - fault_dt).total_seconds())
                for dt in times
            )

            before_fault = any(
                0 <= (fault_dt - dt).total_seconds() <= 600
                for dt in times
            )

            after_fault = any(
                0 <= (dt - fault_dt).total_seconds() <= 600
                for dt in times
            )

        else:

            nearest_seconds = None
            before_fault = False
            after_fault = False

        representative = str(
            items[0].get("message", "")
        )

        if has_error:

            if count >= 10 and before_fault:
                priority = "高"

            elif before_fault or after_fault or count >= 3:
                priority = "中"

            else:
                priority = "低"

        else:

            if count >= 10 and before_fault:
                priority = "中"

            else:
                priority = "低"

        if has_error:
            category = "Windows 错误事件"
            level_description = "Windows 错误级别"
        else:
            category = "Windows 警告事件"
            level_description = "Windows 警告级别"

        basis = (
            "{}；本组采集到 {} 条；{}"
        ).format(
            level_description,
            count,
            time_evidence
        )

        findings.append({
            "priority": priority,
            "category": category,
            "source": source,
            "event_id": event_id,
            "log": log_name,
            "count": count,
            "first_time": first_time,
            "last_time": last_time,
            "nearest_seconds": nearest_seconds,
            "message": representative,
            "basis": basis,
            "recommendation": get_recommendation(
                representative,
                source
            )
        })

    for record in log_records:

        level_type = get_level_type(
            record.get("level", "")
        )

        if level_type == "其他":
            continue

        dt = record["datetime"]

        time_evidence = build_time_evidence(
            [dt],
            fault_dt
        )

        if fault_dt is not None:

            delta = abs(
                (dt - fault_dt).total_seconds()
            )

            before_fault = 0 <= (
                fault_dt - dt
            ).total_seconds() <= 600

            after_fault = 0 <= (
                dt - fault_dt
            ).total_seconds() <= 600

        else:

            delta = None
            before_fault = False
            after_fault = False

        if level_type == "错误":

            if before_fault or after_fault:
                priority = "中"
            else:
                priority = "低"

        else:

            priority = "低"

        findings.append({
            "priority": priority,
            "category": "程序日志" + level_type,
            "source": record["source"],
            "event_id": "-",
            "log": "-",
            "count": 1,
            "first_time": dt,
            "last_time": dt,
            "nearest_seconds": delta,
            "message": record["message"],
            "basis": (
                "程序日志级别为 {}；{}"
            ).format(
                level_type,
                time_evidence
            ),
            "recommendation": get_recommendation(
                record["message"],
                record["source"]
            )
        })

    priority_order = {
        "高": 0,
        "中": 1,
        "低": 2
    }

    findings.sort(
        key=lambda item: (
            priority_order.get(item["priority"], 9),
            item["nearest_seconds"]
            if item["nearest_seconds"] is not None
            else float("inf"),
            -item["count"]
        )
    )

    return findings


# =========================================================
# 五、HTML 报告生成
# =========================================================

def generate_html_report(session, output_path):

    info = session.get("system_info") or {}
    events = session.get("events", [])
    logs = session.get("logs", [])

    # 所有 Windows 事件均进入时间线、自动分析和关联分析。
    # R001 只增加“已知问题”标记，不允许因为已知而被过滤。
    known_issue_events = [
        event for event in events
        if is_ignored_known_r001_event(event)
    ]
    diagnostic_events = list(events)

    # -----------------------------------------------------
    # 通用表格行
    # -----------------------------------------------------

    def row(label, value):

        return (
            "<tr><th>{}</th><td>{}</td></tr>".format(
                escape(str(label)),
                escape(str(value))
            )
        )

    # -----------------------------------------------------
    # 一、任务信息
    # -----------------------------------------------------

    task_rows = (
        row("任务编号", session.get("id"))
        + row("开始时间", session.get("started_at"))
        + row("结束时间", session.get("ended_at"))
        + row(
            "用户标记故障时间",
            session.get("fault_at") or "未标记"
        )
    )

    # -----------------------------------------------------
    # 二、系统信息
    # -----------------------------------------------------

    system_rows = "".join(
        row(k, v) for k, v in info.items()
    )

    if not system_rows:
        system_rows = (
            "<tr><td colspan='2'>没有系统信息。</td></tr>"
        )

    # -----------------------------------------------------
    # 三、程序日志解析
    # -----------------------------------------------------

    log_records, unparsed_count = parse_log_lines(logs)

    # -----------------------------------------------------
    # 四、故障时间
    # -----------------------------------------------------

    fault_dt = parse_time(
        session.get("fault_at")
    )

    # -----------------------------------------------------
    # 五、Windows 原始事件
    # -----------------------------------------------------
    event_rows = ""

    for event in events:

        cells = "".join(
            "<td>{}</td>".format(
                escape(str(event.get(k, ""))[:5000])
            )
            for k in (
                "time",
                "event_id",
                "level",
                "source",
                "log",
                "message"
            )
        )
        known_label = (
            "已知问题（R001）"
            if is_ignored_known_r001_event(event)
            else "普通事件"
        )
        cells += "<td>{}</td>".format(escape(known_label))
        level = str(event.get("level", ""))
        event_rows += (
            '<tr data-row data-filter-group="events" data-level="{}">'
            "{}</tr>"
        ).format(escape(level), cells)

    if not event_rows:

        event_rows = (
            '<tr data-empty-for="events"><td colspan="7">'
            "没有采集到 Windows 事件。</td></tr>"
        )

    # -----------------------------------------------------
    # 六、Windows 重复事件汇总
    # -----------------------------------------------------

    event_groups = defaultdict(list)

    for event in events:

        key = (
            str(event.get("source", "")),
            str(event.get("event_id", "")),
            str(event.get("log", ""))
        )

        event_groups[key].append(event)

    summary_rows = ""

    for (source, event_id, log_name), items in sorted(
        event_groups.items(),
        key=lambda item: len(item[1]),
        reverse=True
    ):

        if len(items) < 2:
            continue

        times = [
            dt
            for dt in (
                parse_time(item.get("time"))
                for item in items
            )
            if dt is not None
        ]

        first_time = (
            format_datetime(min(times))
            if times else "未知"
        )

        last_time = (
            format_datetime(max(times))
            if times else "未知"
        )

        summary_rows += (
            "<tr>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "</tr>"
        ).format(
            escape(source),
            escape(event_id),
            escape(log_name),
            len(items),
            escape(first_time),
            escape(last_time),
            "已知问题（R001）" if any(
                is_ignored_known_r001_event(x) for x in items
            ) else "普通事件"
        )

    if not summary_rows:

        summary_rows = (
            '<tr><td colspan="6">'
            "没有发现重复的 Windows 事件。"
            "</td></tr>"
        )

    # -----------------------------------------------------
    # 七、故障时间线
    # -----------------------------------------------------

    timeline_records = []

    for event in events:

        dt = parse_time(event.get("time"))

        if dt is None:
            continue

        timeline_records.append({
            "datetime": dt,
            "time": dt.strftime("%Y-%m-%d %H:%M:%S"),
            "type": "Windows 事件",
            "source": "{} / ID {}{}".format(
                event.get("source", ""),
                event.get("event_id", ""),
                " / 已知问题 R001" if is_ignored_known_r001_event(event) else ""
            ),
            "level": event.get("level", ""),
            "message": event.get("message", "")
        })

    timeline_records.extend(log_records)

    if fault_dt is not None:

        timeline_records.append({
            "datetime": fault_dt,
            "time": fault_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "type": "故障时间标记",
            "source": "用户手动标记",
            "level": "",
            "message": "用户在此时刻记录故障发生"
        })

    timeline_records.sort(
        key=lambda item: item["datetime"]
    )

    timeline_rows = ""

    for item in timeline_records:

        if item["type"] == "故障时间标记":

            row_class = "fault-row"
            relation = "故障时刻"

        else:

            row_class = ""

            relation = relation_to_fault(
                item["datetime"],
                fault_dt
            )

        timeline_rows += (
            '<tr class="{}" data-row data-filter-group="timeline" '
            'data-level="{}">'
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "</tr>"
        ).format(
            row_class,
            escape(str(item.get("level", ""))),
            escape(item["time"]),
            escape(item["type"]),
            escape(item["source"]),
            escape(str(item["level"])),
            escape(str(item["message"])[:1500]),
            escape(relation)
        )

    if not timeline_rows:

        timeline_rows = (
            '<tr data-empty-for="timeline"><td colspan="6">'
            "没有可用于时间线分析的记录。"
            "</td></tr>"
        )

    # -----------------------------------------------------
    # 八、新版规则引擎自动故障分析
    # -----------------------------------------------------

    findings = analyze_faults_with_rules(
        events,
        log_records,
        fault_dt
    )

    # -----------------------------------------------------
    # 九、多条异常线索关联分析
    # -----------------------------------------------------

    correlations = analyze_correlations(
        findings,
        window_seconds=600
    )

    correlation_rows = ""

    for index, item in enumerate(correlations, 1):

        priority = item.get("priority", "低")

        if priority == "高":
            priority_class = "priority-high"

        elif priority == "中":
            priority_class = "priority-medium"

        else:
            priority_class = "priority-low"

        nearest_gap = item.get("nearest_gap_seconds")

        if nearest_gap is None:
            gap_text = "未知"
        else:
            gap_text = format_delta(nearest_gap)

        source_text = "、".join(
            item.get("source_types", [])
        )

        rule_text = "、".join(
            item.get("rule_ids", [])
        )

        rule_name_text = "、".join(
            item.get("rule_names", [])
        )

        message_text = "\n".join(
            str(message)
            for message in item.get("messages", [])
        )

        recommendation_text = "\n".join(
            str(recommendation)
            for recommendation in item.get("recommendations", [])
        )

        correlation_rows += (
            '<tr class="{}">'
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "</tr>"
        ).format(
            priority_class,
            escape(str(index)),
            escape(str(priority)),
            escape(str(item.get("finding_count", 0))),
            escape(source_text),
            escape(rule_text),
            escape(rule_name_text),
            escape(str(gap_text)),
            escape(str(item.get("evidence", ""))),
            escape(message_text),
            escape(recommendation_text)
        )

    if not correlation_rows:

        correlation_rows = (
            '<tr><td colspan="10">'
            "当前没有发现符合条件的跨来源关联线索。"
            "</td></tr>"
        )

    correlation_graph = build_correlation_graph(correlations)

    # -----------------------------------------------------
    # 十、统计自动故障分析结果
    # -----------------------------------------------------

    high_count = sum(
        1 for item in findings
        if item["priority"] == "高"
    )

    medium_count = sum(
        1 for item in findings
        if item["priority"] == "中"
    )

    low_count = sum(
        1 for item in findings
        if item["priority"] == "低"
    )

    analysis_rows = ""

    for item in findings:

        priority = item["priority"]

        if priority == "高":
            priority_class = "priority-high"

        elif priority == "中":
            priority_class = "priority-medium"

        else:
            priority_class = "priority-low"

        if item["nearest_seconds"] is None:
            distance = "未标记故障时间"
        else:
            distance = format_delta(
                item["nearest_seconds"]
            )

        analysis_rows += (
            '<tr class="{}" data-row data-filter-group="analysis" '
            'data-level="{}">'
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "<td>{}</td>"
            "</tr>"
        ).format(
            priority_class,
            escape(str(item.get("priority", "低"))),
            escape(str(item.get("priority", "低"))),
            escape(str(item.get("rule_id", "未知"))),
            escape(str(item.get("category", "未知"))),
            escape(str(item.get("source", "未知"))),
            escape(str(item.get("count", 0))),
            escape(format_datetime(item.get("first_time"))),
            escape(format_datetime(item.get("last_time"))),
            escape(str(item.get("rule_name", "未知"))),
            escape(str(item.get("possible_cause", "暂无"))),
            escape(str(item.get("message", ""))[:1000]),
            escape(str(item.get("confidence", "低"))),
            escape(str(distance)),
            escape(str(item.get("basis", ""))),
            escape(str(item.get("recommendation", ""))),
            escape(item.get("known_issue_label") or "普通问题")
        )

    if not analysis_rows:

        analysis_rows = (
            '<tr><td colspan="15">'
            "没有识别到 ERROR、WARNING 等异常记录。"
            "</td></tr>"
        )

    # -----------------------------------------------------
    # 十一、分析摘要
    # -----------------------------------------------------

    if not findings:

        analysis_summary = (
            "当前采集的数据中没有发现符合本地规则的错误或警告记录。"
            "这不代表系统一定没有故障。"
        )

    else:

        analysis_summary = (
            "本次识别到 {} 条异常线索：高关注 {} 条，"
            "中关注 {} 条，低关注 {} 条。"
        ).format(
            len(findings),
            high_count,
            medium_count,
            low_count
        )

    if fault_dt is None:

        analysis_summary += (
            "由于没有标记故障时间，无法判断异常与故障时间的接近程度。"
        )

    # -----------------------------------------------------
    # 十二、Windows 事件采集上限提示
    # -----------------------------------------------------

    event_limit = 200
    diagnostic_event_count = len(diagnostic_events)
    known_event_count = len(known_issue_events)

    if diagnostic_event_count >= event_limit:
        collection_limit_notice = (
            "本次保留 {} 条可参与诊断的 Windows 事件，"
            "已达到当前 200 条诊断事件采集上限。"
            "符合条件的其他事件总数可能超过 200 条。"
        ).format(diagnostic_event_count)
    else:
        collection_limit_notice = (
            "本次保留 {} 条可参与诊断的 Windows 事件，"
            "未达到当前 200 条诊断事件采集上限。"
        ).format(diagnostic_event_count)

    if known_event_count:
        collection_limit_notice += (
            " 其中 {} 条属于已知问题 R001（jwNetfilter）；"
            "这些事件仍参与时间线、自动故障分析和关联分析，"
            "仅额外显示已知问题标记。"
        ).format(known_event_count)

    collection_limit_notice += (
        " 以上数量仅代表本次查询时间范围内成功采集到的记录。"
    )

    # -----------------------------------------------------
    # 十三、原始程序日志
    # -----------------------------------------------------

    log_sections = ""

    for item in logs:

        log_sections += (
            "<h3>{}</h3><pre>{}</pre>".format(
                escape(str(item.get("name", "log"))),
                escape(str(item.get("content", "")))
            )
        )

    if not log_sections:
        log_sections = "<p>未导入程序日志。</p>"

    # -----------------------------------------------------
    # 十四、采集说明
    # -----------------------------------------------------

    notes = "".join(
        "<li>{}</li>".format(escape(str(n)))
        for n in session.get("notes", [])
    )

    notes += (
        "<li>成功解析 {} 条程序日志记录，"
        "另有 {} 行未识别时间格式。</li>"
    ).format(
        len(log_records),
        unparsed_count
    )

    notes += (
        "<li>{}</li>"
    ).format(
        escape(collection_limit_notice)
    )

    notes += (
        "<li>已知问题 R001（jwNetfilter）：{} 条；"
        "全部保留并参与时间线、自动故障分析和关联分析，报告中单独标记。</li>"
    ).format(known_event_count)

    notes += (
        "<li>自动故障分析使用本地规则引擎，"
        "规则匹配结果仅用于辅助排查，不代表已经确认故障原因。</li>"
    )

    notes += (
        "<li>匹配置信程度表示规则匹配证据的充分程度，"
        "不是故障原因实际成立的概率。</li>"
    )

    notes += (
        "<li>多条异常线索关联分析用于识别不同来源记录之间的时间联系，"
        "关联结果不代表已经证明存在因果关系。</li>"
    )

    # -----------------------------------------------------
    # 十五、HTML 模板
    # -----------------------------------------------------

    document = """<!doctype html>
<html lang="zh-CN">

<head>
<meta charset="utf-8">

<meta name="viewport" content="width=device-width, initial-scale=1">

<title>BugSnapshot 故障诊断报告</title>

<style>

* {
    box-sizing: border-box;
}

body {
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
    margin: 32px;
    color: #20242a;
    background: #f6f7f9;
}

main {
    max-width: 1500px;
    margin: auto;
    background: white;
    padding: 28px;
    border-radius: 12px;
}

h1 {
    margin-top: 0;
}

h2 {
    border-bottom: 1px solid #ddd;
    padding-bottom: 8px;
    margin-top: 32px;
}

h3 {
    margin-top: 20px;
}

p {
    line-height: 1.7;
}

table {
    border-collapse: collapse;
    width: 100%;
    font-size: 13px;
    margin-bottom: 18px;
}

td, th {
    border: 1px solid #ddd;
    padding: 10px;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
}

th {
    background: #f0f3f7;
    font-weight: bold;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #f4f5f7;
    padding: 14px;
    border-radius: 6px;
    line-height: 1.6;
}

.notice {
    background: #fff4d6;
    padding: 14px;
    border-radius: 6px;
    line-height: 1.7;
}

.table-scroll {
    width: 100%;
    overflow-x: auto;
    overflow-y: hidden;
    margin-bottom: 24px;
    border: 1px solid #e1e1e1;
    border-radius: 6px;
}

.timeline-table {
    min-width: 1250px;
    table-layout: fixed;
    margin-bottom: 0;
}

.timeline-table th:nth-child(1),
.timeline-table td:nth-child(1) {
    width: 180px;
    white-space: nowrap;
}

.timeline-table th:nth-child(2),
.timeline-table td:nth-child(2) {
    width: 120px;
}

.timeline-table th:nth-child(3),
.timeline-table td:nth-child(3) {
    width: 240px;
}

.timeline-table th:nth-child(4),
.timeline-table td:nth-child(4) {
    width: 110px;
    white-space: nowrap;
}

.timeline-table th:nth-child(5),
.timeline-table td:nth-child(5) {
    width: 470px;
}

.timeline-table th:nth-child(6),
.timeline-table td:nth-child(6) {
    width: 180px;
    white-space: nowrap;
}

.event-table {
    min-width: 1250px;
    table-layout: fixed;
    margin-bottom: 0;
}

.event-table th:nth-child(1),
.event-table td:nth-child(1) {
    width: 180px;
    white-space: nowrap;
}

.event-table th:nth-child(2),
.event-table td:nth-child(2) {
    width: 80px;
    white-space: nowrap;
}

.event-table th:nth-child(3),
.event-table td:nth-child(3) {
    width: 90px;
    white-space: nowrap;
}

.event-table th:nth-child(4),
.event-table td:nth-child(4) {
    width: 230px;
}

.event-table th:nth-child(5),
.event-table td:nth-child(5) {
    width: 100px;
}

.event-table th:nth-child(6),
.event-table td:nth-child(6) {
    width: 500px;
}

/* 自动故障分析表格 */

.event-table th:nth-child(7), .event-table td:nth-child(7) {
    width: 150px;
    white-space: nowrap;
}
.analysis-table {
    min-width: 3000px;
    table-layout: fixed;
    margin-bottom: 0;
}

.analysis-table th:nth-child(1),
.analysis-table td:nth-child(1) {
    width: 90px;
}

.analysis-table th:nth-child(2),
.analysis-table td:nth-child(2) {
    width: 100px;
}

.analysis-table th:nth-child(3),
.analysis-table td:nth-child(3) {
    width: 160px;
}

.analysis-table th:nth-child(4),
.analysis-table td:nth-child(4) {
    width: 180px;
}

.analysis-table th:nth-child(5),
.analysis-table td:nth-child(5) {
    width: 110px;
}

.analysis-table th:nth-child(6),
.analysis-table td:nth-child(6) {
    width: 180px;
}

.analysis-table th:nth-child(7),
.analysis-table td:nth-child(7) {
    width: 180px;
}

.analysis-table th:nth-child(8),
.analysis-table td:nth-child(8) {
    width: 180px;
}

.analysis-table th:nth-child(9),
.analysis-table td:nth-child(9) {
    width: 320px;
}

.analysis-table th:nth-child(10),
.analysis-table td:nth-child(10) {
    width: 320px;
}

.analysis-table th:nth-child(11),
.analysis-table td:nth-child(11) {
    width: 120px;
}

.analysis-table th:nth-child(12),
.analysis-table td:nth-child(12) {
    width: 150px;
}

.analysis-table th:nth-child(13),
.analysis-table td:nth-child(13) {
    width: 300px;
}

.analysis-table th:nth-child(14),
.analysis-table td:nth-child(14) {
    width: 380px;
}

.analysis-table th:nth-child(15),
.analysis-table td:nth-child(15) {
    width: 160px;
    white-space: nowrap;
}

/* 多条异常线索关联分析表格 */

.correlation-table {
    min-width: 2200px;
    table-layout: fixed;
    margin-bottom: 0;
}

.correlation-table th:nth-child(1),
.correlation-table td:nth-child(1) {
    width: 80px;
}

.correlation-table th:nth-child(2),
.correlation-table td:nth-child(2) {
    width: 100px;
}

.correlation-table th:nth-child(3),
.correlation-table td:nth-child(3) {
    width: 100px;
}

.correlation-table th:nth-child(4),
.correlation-table td:nth-child(4) {
    width: 220px;
}

.correlation-table th:nth-child(5),
.correlation-table td:nth-child(5) {
    width: 150px;
}

.correlation-table th:nth-child(6),
.correlation-table td:nth-child(6) {
    width: 250px;
}

.correlation-table th:nth-child(7),
.correlation-table td:nth-child(7) {
    width: 150px;
}

.correlation-table th:nth-child(8),
.correlation-table td:nth-child(8) {
    width: 320px;
}

.correlation-table th:nth-child(9),
.correlation-table td:nth-child(9) {
    width: 400px;
}

.correlation-table th:nth-child(10),
.correlation-table td:nth-child(10) {
    width: 400px;
}

.priority-high {
    background: #fff0ed;
}

.priority-medium {
    background: #fff8e8;
}

.priority-low {
    background: #f5f7fa;
}

.fault-row {
    background: #fff0d9;
    font-weight: bold;
}

.fault-row td {
    border-top: 2px solid #e4a13a;
    border-bottom: 2px solid #e4a13a;
}

@media (max-width: 768px) {

    body {
        margin: 10px;
    }

    main {
        padding: 16px;
    }

    h1 {
        font-size: 24px;
    }

    h2 {
        font-size: 19px;
    }
}

__INTERACTIVE_CSS__

</style>

</head>

<body>

<main id="top">

<h1>BugSnapshot 故障诊断报告</h1>

<div class="notice">
本报告由本地采集工具生成。
自动分析结果仅用于辅助排查。
事件与故障时间接近不代表二者存在因果关系。
请人工核对原始证据。
</div>

__BS_TOOLBAR__

<h2 id="sec-task">一、任务信息</h2>

<table>
__TASK_ROWS__
</table>

<h2 id="sec-system">二、系统信息</h2>

<table>
__SYSTEM_ROWS__
</table>

<h2 id="sec-timeline">三、故障时间线</h2>

<p>
时间线将全部 Windows 事件和能够识别时间的程序日志按发生时间排序。
已知问题 R001（jwNetfilter）也会保留在时间线中，并明确标记。
橙色行表示用户手动标记的故障时间。
可以在表格底部横向滚动查看完整内容。
</p>

<div class="table-scroll">

<table class="timeline-table">

<tr>
<th>时间</th>
<th>记录类型</th>
<th>来源</th>
<th>级别</th>
<th>内容</th>
<th>与故障时间的关系</th>
</tr>

__TIMELINE_ROWS__

</table>

</div>

<h2 id="sec-summary">四、Windows 重复事件汇总</h2>

<p>
按照事件来源、事件 ID 和日志名称进行分组。
这里只做原始证据统计，不会删除原始事件。
已知问题 R001（jwNetfilter）记录会保留在本汇总中，并明确标记；不会因已知而从诊断中排除。
首次发生时间和最后发生时间仅根据本次采集到的事件计算。
</p>

<div class="notice">
__COLLECTION_LIMIT_NOTICE__
</div>

<div class="table-scroll">

<table>

<tr>
<th>来源</th>
<th>事件 ID</th>
<th>日志</th>
<th>本次采集次数</th>
<th>首次发生时间</th>
<th>最后发生时间</th>
</tr>

__SUMMARY_ROWS__

</table>

</div>

<h2 id="sec-analysis">五、自动故障分析</h2>

<div class="notice">
__ANALYSIS_SUMMARY__
</div>

<p>
关注级别是根据错误类型、同类记录数量和与故障时间的接近程度，
按照本地规则计算的排查优先级，不代表已经确定故障原因。
规则编号用于标识命中的本地规则。
可能原因是根据日志内容匹配得到的排查线索，并非已经确认的根本原因。
匹配置信程度表示规则匹配证据的充分程度，不是故障原因实际成立的概率。
“首次发生”和“最后发生”仅针对本次采集到的记录。
</p>

<div class="table-scroll">

<table class="analysis-table">

<tr>
<th>关注级别</th>
<th>规则编号</th>
<th>异常类型</th>
<th>来源</th>
<th>本次采集次数</th>
<th>首次发生时间</th>
<th>最后发生时间</th>
<th>规则名称</th>
<th>可能原因</th>
<th>异常内容</th>
<th>匹配置信程度</th>
<th>距离故障时间</th>
<th>判断依据</th>
<th>建议排查方向</th>
<th>已知问题标记</th>
</tr>

__ANALYSIS_ROWS__

</table>

</div>

<h2 id="sec-correlation">六、多条异常线索关联分析</h2>

<div class="notice">
本部分用于寻找不同来源异常记录之间的时间关联。
默认关联窗口为 10 分钟。
关联结果仅表示不同来源的异常线索在时间上接近，
不能单独证明它们存在因果关系，也不能直接认定故障根因。
</div>

<div class="table-scroll">

<table class="correlation-table">

<tr>
<th>关联组</th>
<th>关注级别</th>
<th>线索数量</th>
<th>涉及来源</th>
<th>规则编号</th>
<th>规则名称</th>
<th>最近时间间隔</th>
<th>关联依据</th>
<th>异常内容</th>
<th>建议排查方向</th>
</tr>

__CORRELATION_ROWS__

</table>

</div>

<h3>线索关联图</h3>

<p class="bs-filter-note">
节点内的编号是命中的规则 ID；连线表示两条线索在时间窗口内相关联。
橙色节点表示较高关注级别的关联组。关联不等于因果。
</p>

__CORRELATION_GRAPH__

<p>
关联组按照线索之间的时间距离和来源建立。
如果多个线索通过其他线索间接连接，也可能被归入同一关联组。
</p>

<h2 id="sec-events">七、Windows 原始事件（普通诊断事件最多 200 条；已知问题事件另行完整保留）</h2>

<div class="table-scroll">

<table class="event-table">

<tr>
<th>时间</th>
<th>ID</th>
<th>级别</th>
<th>来源</th>
<th>日志</th>
<th>消息</th>
<th>已知问题标记</th>
</tr>

__EVENT_ROWS__

</table>

</div>

<h2 id="sec-logs">八、导入的程序日志（原始内容）</h2>

__LOG_SECTIONS__

<h2 id="sec-notes">九、采集说明</h2>

<ul>
__NOTES__
</ul>

<h2 id="sec-privacy">十、隐私检查</h2>

<p>
请检查日志、事件消息和附件是否包含用户名、文件路径、
邮箱、访问令牌、密钥或其他个人信息，再分享本报告。
</p>

</main>

__BS_NAV__
__BS_BACKTOP__

__INTERACTIVE_JS__

</body>
</html>
"""

    # -----------------------------------------------------
    # 十六、替换 HTML 模板标记
    # -----------------------------------------------------

    replacements = {
        "__TASK_ROWS__": task_rows,
        "__SYSTEM_ROWS__": system_rows,
        "__TIMELINE_ROWS__": timeline_rows,
        "__SUMMARY_ROWS__": summary_rows,
        "__ANALYSIS_SUMMARY__": escape(analysis_summary),
        "__ANALYSIS_ROWS__": analysis_rows,
        "__CORRELATION_ROWS__": correlation_rows,
        "__EVENT_ROWS__": event_rows,
        "__LOG_SECTIONS__": log_sections,
        "__NOTES__": notes,
        "__COLLECTION_LIMIT_NOTICE__": escape(
            collection_limit_notice
        ),
        "__INTERACTIVE_CSS__": INTERACTIVE_CSS,
        "__INTERACTIVE_JS__": INTERACTIVE_JS,
        "__BS_TOOLBAR__": build_toolbar(
            ["错误", "警告", "高", "中", "低"]
        ),
        "__BS_NAV__": build_nav([
            ("sec-task", "任务信息"),
            ("sec-system", "系统信息"),
            ("sec-timeline", "故障时间线"),
            ("sec-summary", "重复事件汇总"),
            ("sec-analysis", "自动故障分析"),
            ("sec-correlation", "线索关联分析"),
            ("sec-events", "Windows 原始事件"),
            ("sec-logs", "程序日志"),
            ("sec-notes", "采集说明"),
            ("sec-privacy", "隐私检查"),
        ]),
        "__BS_BACKTOP__": build_backtop(),
        "__CORRELATION_GRAPH__": correlation_graph,
    }

    for marker, value in replacements.items():
        document = document.replace(marker, value)

    # -----------------------------------------------------
    # 十七、保存 HTML 报告
    # -----------------------------------------------------

    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path.write_text(
        document,
        encoding="utf-8"
    )

    return output_path