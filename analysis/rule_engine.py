"""
BugSnapshot 本地故障规则引擎

功能：
1. 识别常见 Windows 事件和程序日志异常。
2. 对相同 Windows 事件进行分组统计。
3. 计算异常与用户标记故障时间的距离。
4. 输出可能原因、规则编号、置信程度和排查建议。

注意：
规则匹配只提供排查线索，不代表已经确定故障原因。
"""

import re
from datetime import datetime


# =========================================================
# 一、基础工具
# =========================================================

def parse_datetime(value, local_timezone=None):
    """将时间转换为本机本地时间，并统一返回无时区 datetime。

    无时区时间按本地时间解释（例如 Windows 事件时间和 GUI 标记时间）。
    带时区时间先换算到本地时区，再移除 tzinfo，以便与本地时间比较。
    local_timezone 主要用于测试，也可由调用方显式指定目标时区。
    """

    if isinstance(value, datetime):
        dt = value
    elif not value:
        return None
    else:
        value = str(value).strip()
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return None

    if dt.tzinfo is not None:
        try:
            dt = dt.astimezone() if local_timezone is None else dt.astimezone(local_timezone)
        except (ValueError, OverflowError, OSError):
            return None
        dt = dt.replace(tzinfo=None)

    return dt


def is_ignored_known_r001_event(event):
    """兼容旧函数名：判断事件是否属于已知 R001（jwNetfilter）。

    注意：此函数现在只负责识别和标记，不再表示忽略或过滤。
    """
    if not isinstance(event, dict):
        return False

    if event.get("_bugsnapshot_ignored_known_issue") is True:
        return True

    source = str(event.get("source", "")).strip().lower()
    event_id = str(event.get("event_id", "")).strip()
    message = str(event.get("message", ""))

    return (
        source == "service control manager"
        and event_id == "7000"
        and "jwnetfilter" in message.lower()
    )


def is_ignored_known_r001_finding(finding):
    """兼容旧函数名：判断故障线索是否属于已知 jwNetfilter 问题。

    注意：此函数只负责识别，不再用于过滤分析结果。
    """
    if not isinstance(finding, dict):
        return False

    if finding.get("_bugsnapshot_ignored_known_issue") is True:
        return True

    if str(finding.get("rule_id", "")).strip().upper() != "R001":
        return False

    text = " ".join((
        str(finding.get("source", "")),
        str(finding.get("message", "")),
    )).lower()
    return "jwnetfilter" in text


def get_level_type(level):
    """统一判断日志级别。"""

    value = str(level).strip().lower()

    if any(x in value for x in (
        "error", "critical", "fatal",
        "错误", "严重"
    )):
        return "错误"

    if any(x in value for x in (
        "warning", "warn", "警告"
    )):
        return "警告"

    return "其他"


def format_datetime(dt):
    if dt is None:
        return "未知"

    return dt.strftime("%Y-%m-%d %H:%M:%S")


def format_delta(seconds):
    seconds = int(abs(seconds))

    if seconds < 60:
        return "{} 秒".format(seconds)

    minutes, seconds = divmod(seconds, 60)

    if minutes < 60:
        return "{} 分 {} 秒".format(minutes, seconds)

    hours, minutes = divmod(minutes, 60)

    return "{} 小时 {} 分".format(hours, minutes)


def build_time_evidence(times, fault_dt):
    """生成时间关联证据，不推断因果关系。"""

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
# 二、本地故障规则库
# =========================================================

RULES = [
    {
        "id": "R001",
        "name": "Windows 服务启动失败",
        "category": "Windows 服务异常",
        "patterns": [
            r"服务启动失败",
            r"找不到指定的路径",
            r"the system cannot find the path",
            r"failed to start.*service",
            r"service.*failed to start"
        ],
        "cause": "可能与服务程序路径错误、文件缺失或安装配置异常有关。",
        "recommendation": (
            "检查相关 Windows 服务的程序路径、驱动文件是否存在，"
            "以及软件安装目录是否发生变化。"
            "建议优先使用软件官方修复工具或联系管理员。"
        )
    },
    {
        "id": "R002",
        "name": "程序崩溃",
        "category": "应用程序异常",
        "patterns": [
            r"application crash",
            r"application error",
            r"程序崩溃",
            r"程序停止工作",
            r"faulting application",
            r"unhandled exception",
            r"application terminated unexpectedly",
            r"exception code:\s*0xc0000005"
        ],
        "cause": "可能与程序异常退出、未处理异常或依赖组件故障有关。",
        "recommendation": (
            "检查应用程序错误日志、异常堆栈、故障模块和程序版本，"
            "确认故障前是否更新过软件或依赖组件。"
        )
    },
    {
        "id": "R003",
        "name": "数据库连接异常",
        "category": "数据库异常",
        "patterns": [
            r"database",
            r"数据库",
            r"sql connection",
            r"connection refused",
            r"connection failed",
            r"连接失败"
        ],
        "cause": "可能与数据库服务状态、连接地址或连接配置有关。",
        "recommendation": (
            "检查数据库服务状态、连接地址、端口、账号权限和连接配置，"
            "并确认数据库是否可以正常访问。"
        )
    },
    {
        "id": "R004",
        "name": "网络连接或响应超时",
        "category": "网络异常",
        "patterns": [
            r"timeout",
            r"timed out",
            r"超时",
            r"network unreachable",
            r"network error",
            r"网络连接失败",
            r"connection reset",
            r"域名解析",
            r"dns解析",
            r"name resolution",
            r"getaddrinfo",
            r"no such host",
            r"temporary failure in name resolution",
            r"nodename nor servname"
        ],
        "cause": "可能与网络中断、远程服务响应缓慢或连接不稳定有关。",
        "recommendation": (
            "检查网络连通性、DNS、目标服务器状态和服务响应时间，"
            "确认是否存在网络丢包或连接中断。"
        )
    },
    {
        "id": "R005",
        "name": "内存不足",
        "category": "内存异常",
        "patterns": [
            r"out of memory",
            r"memory error",
            r"内存不足",
            r"内存溢出",
            r"cannot allocate memory"
        ],
        "cause": "可能与系统可用内存不足或程序内存占用异常有关。",
        "recommendation": (
            "检查系统可用内存、进程内存占用和程序是否存在内存泄漏。"
        )
    },
    {
        "id": "R006",
        "name": "磁盘空间或读写异常",
        "category": "磁盘异常",
        "patterns": [
            r"disk full",
            r"no space left",
            r"磁盘空间不足",
            r"磁盘错误",
            r"i/o error",
            r"disk error"
        ],
        "cause": "可能与磁盘剩余空间不足、磁盘读写异常或目录权限有关。",
        "recommendation": (
            "检查磁盘剩余空间、磁盘健康状态、读写错误和相关目录权限。"
        )
    },
    {
        "id": "R007",
        "name": "访问权限异常",
        "category": "权限异常",
        "patterns": [
            r"access denied",
            r"permission denied",
            r"拒绝访问",
            r"权限不足",
            r"unauthorized"
        ],
        "cause": "可能与文件、目录、服务或账户权限配置有关。",
        "recommendation": (
            "检查运行账户、文件和目录访问权限，"
            "确认程序是否具有执行当前操作所需的权限。"
        )
    },
    {
        "id": "R009",
        "name": "Windows 蓝屏或系统崩溃",
        "category": "系统稳定性异常",
        "patterns": [
            r"蓝屏",
            r"blue screen",
            r"bsod",
            r"bug\s?check",
            r"系统崩溃",
            r"kernel panic",
            r"stop error",
            r"IRQL_NOT_LESS_OR_EQUAL",
            r"PAGE_FAULT_IN_NONPAGED_AREA",
            r"SYSTEM_SERVICE_EXCEPTION"
        ],
        "cause": "可能与设备驱动、硬件状态或系统文件异常有关。",
        "recommendation": (
            "检查最近安装或更新的驱动与硬件变更，"
            "查看 C:\\Windows\\Minidump 下的蓝屏转储文件，"
            "并结合事件查看器中的 BugCheck 记录进一步分析。"
            "蓝屏原因通常需要结合转储文件才能确认。"
        )
    },
    {
        "id": "R010",
        "name": "设备驱动异常",
        "category": "驱动异常",
        "patterns": [
            r"驱动加载失败",
            r"驱动.*异常",
            r"driver.*fail",
            r"failed.*driver",
            r"device driver",
            r"driver.*not found",
            r"驱动签名",
            r"驱动.*缺失"
        ],
        "cause": "可能与驱动版本不兼容、签名异常或驱动文件缺失有关。",
        "recommendation": (
            "检查设备管理器中的设备状态、驱动版本与签名，"
            "确认最近是否更新过驱动或系统，"
            "必要时回滚驱动或安装设备厂商提供的官方版本。"
        )
    },
    {
        "id": "R011",
        "name": "Windows 更新失败",
        "category": "系统更新异常",
        "patterns": [
            r"windows update",
            r"更新失败",
            r"update.*fail",
            r"failed.*update",
            r"补丁.*失败",
            r"0x8007[0-9a-f]{2}",
            r"KB\d{6,}",
            r"安装.*更新"
        ],
        "cause": "可能与更新服务状态、网络连接或系统文件完整性有关。",
        "recommendation": (
            "检查 Windows Update 服务状态、网络连接和磁盘剩余空间，"
            "查看更新错误代码，"
            "必要时运行系统文件检查后再重试更新。"
        )
    },
    {
        "id": "R012",
        "name": "系统文件损坏或缺失",
        "category": "系统文件异常",
        "patterns": [
            r"系统文件.*损坏",
            r"system file.*corrupt",
            r"corrupt.*system file",
            r"sfc.*(error|fail)",
            r"文件损坏",
            r"missing.*\.dll",
            r"\.dll.*not found",
            r"找不到.*\.dll",
            r"系统文件.*缺失"
        ],
        "cause": "可能与系统文件损坏、缺失或被替换有关。",
        "recommendation": (
            "以管理员身份运行 sfc /scannow 检查系统文件完整性，"
            "如仍有问题可结合 DISM 工具修复系统映像，"
            "并核对最近是否安装过可能修改系统文件的软件。"
        )
    },
    {
        "id": "R013",
        "name": "账户登录或认证异常",
        "category": "账户与认证异常",
        "patterns": [
            r"登录失败",
            r"login failed",
            r"logon failure",
            r"authentication failed",
            r"认证失败",
            r"账户锁定",
            r"account locked",
            r"密码错误",
            r"invalid password",
            r"凭据.*失败"
        ],
        "cause": "可能与凭据错误、账户策略或认证服务状态有关。",
        "recommendation": (
            "检查账户是否被锁定、密码是否正确，"
            "以及认证相关服务是否正常，"
            "并核对最近是否修改过账户或安全策略。"
        )
    },
    {
        "id": "R014",
        "name": "进程无响应或死锁",
        "category": "应用程序异常",
        "patterns": [
            r"进程无响应",
            r"程序无响应",
            r"not responding",
            r"application hang",
            r"hang detected",
            r"应用挂起",
            r"进程卡死",
            r"程序卡死",
            r"deadlock",
            r"死锁"
        ],
        "cause": "可能与程序逻辑阻塞、资源等待或线程死锁有关。",
        "recommendation": (
            "记录无响应进程的 PID、模块与等待资源，"
            "查看应用程序日志和事件查看器中的 Hang 事件，"
            "必要时采集进程转储文件分析调用栈。"
        )
    }
]


# =========================================================
# 三、规则匹配
# =========================================================

def match_rule(message, source=""):
    """根据异常内容匹配最符合的规则。"""

    text = (
        str(message) + " " + str(source)
    ).lower()

    for rule in RULES:
        for pattern in rule["patterns"]:
            if re.search(pattern, text, re.IGNORECASE):
                return rule

    return {
        "id": "R008",
        "name": "通用错误",
        "category": "其他异常",
        "cause": "当前规则库未找到明确匹配项，需要进一步检查原始日志。",
        "recommendation": (
            "查看原始日志、上下游操作和相关系统事件，"
            "结合故障发生前后的变化进一步排查。"
        )
    }


# =========================================================
# 四、关注级别判断
# =========================================================

def calculate_priority(level, count, before_fault, after_fault):
    """根据错误级别、次数和时间关系安排排查优先级。"""

    if level == "错误":

        if count >= 10 and before_fault:
            return "高"

        if before_fault or after_fault or count >= 3:
            return "中"

        return "低"

    if level == "警告":

        if count >= 10 and before_fault:
            return "中"

        return "低"

    return "低"


def calculate_confidence(rule_id, level, count, before_fault, after_fault):
    """
    估计规则匹配置信程度。

    该值仅表示规则匹配证据的充分程度，
    不是故障原因真实成立的概率。
    """

    if rule_id == "R008":
        return "低"

    if level == "错误" and count >= 3 and (
        before_fault or after_fault
    ):
        return "较高"

    if level == "错误":
        return "中"

    if level == "警告":
        return "中"

    return "低"


# =========================================================
# 五、主分析函数
# =========================================================

def analyze_faults(events, log_records, fault_dt):
    """
    分析 Windows 事件和程序日志。

    返回字段兼容现有 report/generator.py：
    priority、category、source、event_id、log、
    count、first_time、last_time、nearest_seconds、
    message、basis、recommendation。

    同时增加：
    rule_id、rule_name、possible_cause、confidence。
    """

    findings = []

    fault_dt = parse_datetime(fault_dt)

    # -----------------------------------------------------
    # 1. Windows 事件分组
    # -----------------------------------------------------

    groups = {}

    for event in events:

        key = (
            str(event.get("source", "")),
            str(event.get("event_id", "")),
            str(event.get("log", ""))
        )

        groups.setdefault(key, []).append(event)

    for key, items in groups.items():

        source, event_id, log_name = key

        levels = [
            get_level_type(item.get("level", ""))
            for item in items
        ]

        if "错误" in levels:
            level = "错误"
        elif "警告" in levels:
            level = "警告"
        else:
            continue

        times = []

        for item in items:
            dt = parse_datetime(item.get("time"))

            if dt is not None:
                times.append(dt)

        if not times:
            continue

        first_time = min(times)
        last_time = max(times)
        count = len(items)

        messages = [
            str(item.get("message", ""))
            for item in items
        ]

        representative = messages[0]

        combined_message = " ".join(messages)

        rule = match_rule(combined_message, source)

        before_fault = False
        after_fault = False
        nearest_seconds = None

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

        priority = calculate_priority(
            level,
            count,
            before_fault,
            after_fault
        )

        confidence = calculate_confidence(
            rule["id"],
            level,
            count,
            before_fault,
            after_fault
        )

        time_evidence = build_time_evidence(
            times,
            fault_dt
        )

        basis = (
            "规则 {}（{}）匹配；"
            "本组采集到 {} 条记录；{}"
        ).format(
            rule["id"],
            rule["name"],
            count,
            time_evidence
        )

        is_known_r001 = (
            rule["id"] == "R001"
            and "jwnetfilter" in combined_message.lower()
        )

        findings.append({
            "priority": priority,
            "category": rule["category"],
            "source": source,
            "event_id": event_id,
            "log": log_name,
            "count": count,
            "first_time": first_time,
            "last_time": last_time,
            "nearest_seconds": nearest_seconds,
            "message": representative,
            "basis": basis,
            "recommendation": rule["recommendation"],
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "possible_cause": rule["cause"],
            "confidence": confidence,
            "known_issue": is_known_r001,
            "known_issue_id": "R001" if is_known_r001 else "",
            "known_issue_label": "已知问题（R001）" if is_known_r001 else ""
        })

    # -----------------------------------------------------
    # 2. 程序日志分析
    # -----------------------------------------------------

    # 先把有效日志整理出来。程序崩溃相关的多行日志可能属于同一次崩溃，
    # 不能逐行生成多条重复故障；这里按来源、程序名称和时间窗口合并。
    prepared_records = []

    for record in log_records:
        level = get_level_type(record.get("level", ""))

        if level == "其他":
            continue

        dt = parse_datetime(record.get("datetime") or record.get("time"))
        if dt is None:
            continue

        source = str(record.get("source", "程序日志"))
        message = str(record.get("message", ""))
        rule = match_rule(message, source)

        app_match = re.search(
            r"(?:faulting application name|application name)\s*:\s*([^,;\r\n]+)",
            message,
            re.IGNORECASE
        )
        app_name = app_match.group(1).strip() if app_match else ""

        code_match = re.search(
            r"exception code\s*:\s*(0x[0-9a-f]+)",
            message,
            re.IGNORECASE
        )
        exception_code = code_match.group(1).lower() if code_match else ""

        prepared_records.append({
            "level": level,
            "datetime": dt,
            "source": source,
            "message": message,
            "rule": rule,
            "app_name": app_name,
            "exception_code": exception_code
        })

    # R002 崩溃线索按来源、程序名和相邻时间合并；其他规则仍逐条分析。
    crash_records = []
    other_records = []
    for item in prepared_records:
        if item["rule"]["id"] == "R002":
            crash_records.append(item)
        else:
            other_records.append(item)

    crash_groups = []
    for item in sorted(crash_records, key=lambda x: (x["source"], x["app_name"], x["datetime"])):
        matched_group = None
        for group in reversed(crash_groups):
            first = group[0]
            if first["source"] != item["source"]:
                continue
            if first["app_name"] and item["app_name"] and first["app_name"].lower() != item["app_name"].lower():
                continue
            gap = abs((item["datetime"] - group[-1]["datetime"]).total_seconds())
            if gap <= 120:
                matched_group = group
                break
        if matched_group is None:
            crash_groups.append([item])
        else:
            matched_group.append(item)

    # 将崩溃组与非崩溃记录统一转换为分析单元。
    analysis_units = [(group, True) for group in crash_groups]
    analysis_units.extend(([item], False) for item in other_records)

    for items, is_crash_group in analysis_units:
        times = [item["datetime"] for item in items]
        first_time = min(times)
        last_time = max(times)
        source = items[0]["source"]
        level = "错误" if any(item["level"] == "错误" for item in items) else "警告"
        messages = [item["message"] for item in items if item["message"]]
        combined_message = "\n".join(messages)
        rule = match_rule(combined_message, source)

        app_names = sorted(set(item["app_name"] for item in items if item["app_name"]))
        exception_codes = sorted(set(item["exception_code"] for item in items if item["exception_code"]))

        before_fault = False
        after_fault = False
        delta = None
        if fault_dt is not None:
            delta = min(abs((dt - fault_dt).total_seconds()) for dt in times)
            before_fault = any(0 <= (fault_dt - dt).total_seconds() <= 600 for dt in times)
            after_fault = any(0 <= (dt - fault_dt).total_seconds() <= 600 for dt in times)

        count = len(items)
        priority = calculate_priority(level, count, before_fault, after_fault)
        confidence = calculate_confidence(rule["id"], level, count, before_fault, after_fault)
        time_evidence = build_time_evidence(times, fault_dt)

        details = []
        if app_names:
            details.append("程序名称：{}".format("、".join(app_names)))
        if exception_codes:
            details.append("异常代码：{}".format("、".join(exception_codes)))

        display_message = combined_message
        if details:
            display_message = "\n".join(details + [combined_message])

        basis = (
            "规则 {}（{}）匹配；本组归并 {} 条日志；{}"
        ).format(rule["id"], rule["name"], count, time_evidence)
        if details:
            basis += "；" + "；".join(details)

        is_known_r001 = (
            rule["id"] == "R001"
            and "jwnetfilter" in (combined_message + " " + source).lower()
        )

        findings.append({
            "priority": priority,
            "category": rule["category"],
            "source": source,
            "event_id": "-",
            "log": "-",
            "count": count,
            "first_time": first_time,
            "last_time": last_time,
            "nearest_seconds": delta,
            "message": display_message,
            "basis": basis,
            "recommendation": rule["recommendation"],
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "possible_cause": rule["cause"],
            "confidence": confidence,
            "application_name": ", ".join(app_names) if app_names else "",
            "exception_code": ", ".join(exception_codes) if exception_codes else "",
            "known_issue": is_known_r001,
            "known_issue_id": "R001" if is_known_r001 else "",
            "known_issue_label": "已知问题（R001）" if is_known_r001 else ""
        })

    # -----------------------------------------------------
    # 3. 排序
    # -----------------------------------------------------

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
# 六、多条异常线索关联分析
# =========================================================

def _get_finding_source_type(item):
    """区分 Windows 事件和程序日志。"""

    if str(item.get("event_id", "-")) != "-":
        return "Windows系统事件"

    return "程序日志"


def _get_time_gap_seconds(item_a, item_b):
    """
    计算两条异常线索时间区间之间的最短距离。

    如果两个时间区间重叠，距离为 0。
    """

    start_a = parse_datetime(item_a.get("first_time"))
    end_a = parse_datetime(item_a.get("last_time"))
    start_b = parse_datetime(item_b.get("first_time"))
    end_b = parse_datetime(item_b.get("last_time"))

    if None in (start_a, end_a, start_b, end_b):
        return None

    if end_a < start_b:
        return (start_b - end_a).total_seconds()

    if end_b < start_a:
        return (start_a - end_b).total_seconds()

    return 0


def analyze_correlations(findings, window_seconds=600):
    """
    对已经识别出的异常线索进行多来源关联分析。

    关联条件：
    1. 两条线索来自不同来源；
    2. 两条线索的时间区间距离不超过指定窗口；
    3. 两条线索均有有效时间。

    默认时间窗口为 600 秒，即 10 分钟。

    注意：
    关联结果只表示时间和来源上的联系，
    不代表已经确认它们存在因果关系。
    """

    # 所有线索（包括已知问题 R001）都参与关联分析。
    # 已知问题只增加标记，不从关联输入中删除。
    findings = list(findings or [])

    if len(findings) < 2:
        return []

    count = len(findings)

    # 使用邻接表建立线索之间的关联关系
    graph = {
        index: set()
        for index in range(count)
    }

    pair_evidence = {}

    # -----------------------------------------------------
    # 1. 两两比较异常线索
    # -----------------------------------------------------

    for i in range(count):

        for j in range(i + 1, count):

            item_a = findings[i]
            item_b = findings[j]

            source_a = _get_finding_source_type(item_a)
            source_b = _get_finding_source_type(item_b)

            # 同一类来源暂不作为跨来源关联
            if source_a == source_b:
                continue

            gap = _get_time_gap_seconds(
                item_a,
                item_b
            )

            if gap is None or gap > window_seconds:
                continue

            graph[i].add(j)
            graph[j].add(i)

            pair_evidence[(i, j)] = gap

    # -----------------------------------------------------
    # 2. 查找关联组
    # -----------------------------------------------------

    visited = set()
    correlations = []

    for start in range(count):

        if start in visited or not graph[start]:
            continue

        stack = [start]
        component = []

        visited.add(start)

        while stack:

            current = stack.pop()
            component.append(current)

            for neighbor in graph[current]:

                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)

        if len(component) < 2:
            continue

        related_findings = [
            findings[index]
            for index in component
        ]

        # -------------------------------------------------
        # 3. 统计关联组信息
        # -------------------------------------------------

        source_types = sorted(set(
            _get_finding_source_type(item)
            for item in related_findings
        ))

        rule_names = sorted(set(
            item.get("rule_name", "未知规则")
            for item in related_findings
        ))

        rule_ids = sorted(set(
            item.get("rule_id", "未知")
            for item in related_findings
        ))

        messages = []

        for item in related_findings:
            message = str(item.get("message", "")).strip()

            if message and message not in messages:
                messages.append(message)

        valid_gaps = []

        for i in component:
            for j in graph[i]:
                if i < j:
                    gap = pair_evidence.get((i, j))

                    if gap is not None:
                        valid_gaps.append(gap)

        nearest_gap = (
            min(valid_gaps)
            if valid_gaps
            else None
        )

        # -------------------------------------------------
        # 4. 综合关注级别
        # -------------------------------------------------

        priorities = [
            item.get("priority", "低")
            for item in related_findings
        ]

        if "高" in priorities:
            priority = "高"
        elif "中" in priorities:
            priority = "中"
        else:
            priority = "低"

        # -------------------------------------------------
        # 5. 整理排查建议
        # -----------------------------------------------------

        recommendations = []

        for item in related_findings:

            recommendation = str(
                item.get("recommendation", "")
            ).strip()

            if (
                recommendation
                and recommendation not in recommendations
            ):
                recommendations.append(recommendation)

        if source_types == ["Windows系统事件", "程序日志"]:
            relationship = (
                "Windows 系统事件与程序日志"
                "在相近时间段内出现异常"
            )
        else:
            relationship = (
                "不同来源的异常记录"
                "在相近时间段内出现"
            )

        evidence = (
            "共关联 {} 条异常线索；"
            "涉及来源：{}；"
            "涉及规则：{}；"
            "线索之间最近时间间隔：{}"
        ).format(
            len(related_findings),
            "、".join(source_types),
            "、".join(rule_ids),
            format_delta(nearest_gap)
            if nearest_gap is not None
            else "未知"
        )

        correlations.append({
            "priority": priority,
            "finding_count": len(related_findings),
            "source_types": source_types,
            "rule_ids": rule_ids,
            "rule_names": rule_names,
            "relationship": relationship,
            "evidence": evidence,
            "nearest_gap_seconds": nearest_gap,
            "messages": messages,
            "recommendations": recommendations,
            "findings": related_findings,
            "notice": (
                "该关联仅表示异常记录在时间和来源上的联系，"
                "不能单独证明它们存在因果关系。"
            )
        })

    # -----------------------------------------------------
    # 6. 按关注级别和线索数量排序
    # -----------------------------------------------------

    priority_order = {
        "高": 0,
        "中": 1,
        "低": 2
    }

    correlations.sort(
        key=lambda item: (
            priority_order.get(item["priority"], 9),
            -item["finding_count"],
            item["nearest_gap_seconds"]
            if item["nearest_gap_seconds"] is not None
            else float("inf")
        )
    )

    return correlations