
"""根据诊断线索生成受控修复方案。

默认采用拒绝优先策略：只有明确匹配且经过白名单登记的动作才允许自动执行。
其他故障仅提供人工排查建议，不拼接或执行日志中的任意命令。

所有诊断线索都会保留，包括已知问题。
"""

import re


DNS_ERROR_PATTERNS = (
    r"dns",
    r"域名解析",
    r"dns解析",
    r"无法解析域名",
    r"name resolution",
    r"getaddrinfo",
    r"no such host",
    r"temporary failure in name resolution",
    r"nodename nor servname",
)


def _extract_faulting_module(finding):
    """从结构化字段或原始日志中提取故障模块，不猜测。"""

    module = finding.get("faulting_module")
    if module:
        return str(module)

    message = str(finding.get("message", ""))

    patterns = (
        r"Faulting module name\s*:\s*([^\r\n]+)",
        r"故障模块名称\s*[:：]\s*([^\r\n]+)",
        r"Faulting module\s*[:：]\s*([^\r\n]+)",
    )

    for pattern in patterns:
        match = re.search(pattern, message, re.IGNORECASE)
        if match:
            return match.group(1).strip()

    return ""


def _copy_finding_fields(plan, finding):
    """把诊断线索中的结构化信息复制到修复方案。"""

    fields = (
        "source",
        "event_id",
        "log",
        "count",
        "first_time",
        "last_time",
        "nearest_seconds",
        "application_name",
        "exception_code",
        "known_issue",
        "known_issue_id",
        "known_issue_label",
        "possible_cause",
        "confidence",
        "category",
        "priority",
        "basis",
        "recommendation",
    )

    for field in fields:
        if field in finding:
            plan[field] = finding[field]

    plan["faulting_module"] = _extract_faulting_module(finding)

    # 原始诊断证据完整保留在 evidence 中，避免只显示摘要。
    plan["evidence"] = str(finding.get("message", ""))[:12000]

    return plan


def _manual_plan(finding, reason, steps):
    """生成仅供人工排查的方案。"""

    plan = {
        "plan_id": "{}:{}".format(
            finding.get("rule_id", "R000"),
            finding.get("source", "unknown"),
        ),
        "rule_id": finding.get("rule_id", "R000"),
        "rule_name": finding.get("rule_name", "未分类异常"),
        "title": "人工排查：{}".format(
            finding.get("rule_name", "异常")
        ),
        "risk": "需评估",
        "executable": False,
        "action": None,
        "reason": reason,
        "steps": steps,
        "notice": (
            "当前版本不会自动修改此类系统或程序配置。"
            "请先确认故障原因。"
        ),
    }

    return _copy_finding_fields(plan, finding)


def build_repair_plans(findings):
    """把诊断发现转换成可执行或仅供参考的修复方案列表。

    注意：
    1. 不过滤已知问题。
    2. 不执行日志中的命令。
    3. 只有明确 DNS 证据的 R004 才允许清理 DNS 缓存。
    4. 其他故障只提供人工排查建议。
    """

    plans = []

    for index, finding in enumerate(findings or []):
        if not isinstance(finding, dict):
            continue

        rule_id = str(finding.get("rule_id", "R008"))
        message = str(finding.get("message", ""))
        source = str(finding.get("source", ""))
        combined = (message + " " + source).lower()

        if rule_id == "R004" and any(
            re.search(pattern, combined, re.IGNORECASE)
            for pattern in DNS_ERROR_PATTERNS
        ):
            plan = {
                "plan_id": "R004:DNS:{}".format(index),
                "rule_id": rule_id,
                "rule_name": finding.get(
                    "rule_name",
                    "网络连接或响应超时",
                ),
                "title": "清理 Windows DNS 解析缓存",
                "risk": "低",
                "executable": True,
                "action": "flush_dns_cache",
                "reason": (
                    "日志内容明确包含 DNS 或域名解析异常。"
                    "清理本机 DNS 缓存不会删除用户文件或更改网络配置。"
                ),
                "steps": [
                    "执行 Windows 内置命令 ipconfig /flushdns。",
                    "不修改 DNS 服务器地址、网卡配置或路由。",
                    "执行后需要重新测试原来失败的域名或程序。",
                ],
                "notice": (
                    "命令执行成功不等于原应用故障已经解决；"
                    "仍需重新验证原始问题。"
                ),
            }

            _copy_finding_fields(plan, finding)

        elif rule_id == "R001":
            plan = _manual_plan(
                finding,
                (
                    "Windows 服务启动失败可能涉及服务路径、驱动文件、"
                    "启动类型或安全软件。仅凭事件日志不能安全判断"
                    "应启动、重启、修改还是修复该服务。"
                ),
                [
                    "检查服务名称、服务类型和启动类型。",
                    "检查服务可执行文件或驱动文件是否存在。",
                    "核对服务 ImagePath 与实际文件路径。",
                    "检查路径中的空格、中文字符及路径编码是否正确。",
                    "确认不是安全软件、驱动或关键系统服务后，再制定专用修复动作。",
                ],
            )

        elif rule_id == "R003":
            plan = _manual_plan(
                finding,
                (
                    "数据库连接失败可能由服务状态、地址端口、"
                    "凭据、权限或数据库本身导致。自动重启或修改数据库"
                    "可能造成业务中断或数据风险。"
                ),
                [
                    "检查数据库服务是否运行。",
                    "核对连接地址、端口和网络连通性。",
                    "检查应用配置和凭据，不在报告中输出密码。",
                    "确认备份与数据库健康状态后再执行数据库专用修复。",
                ],
            )

        elif rule_id == "R004":
            plan = _manual_plan(
                finding,
                (
                    "网络超时不一定是 DNS 问题，也可能是网络断开、"
                    "防火墙、代理、路由或远端服务故障。"
                    "未发现明确 DNS 证据，因此不自动清理缓存。"
                ),
                [
                    "检查本机网络连接。",
                    "核对目标服务地址和端口。",
                    "检查代理、防火墙和路由配置。",
                    "如确认是域名解析问题，再使用 DNS 缓存清理方案。",
                ],
            )

        elif rule_id == "R006":
            plan = _manual_plan(
                finding,
                (
                    "磁盘异常可能涉及空间不足、文件系统错误或硬件问题。"
                    "自动删除文件可能造成数据丢失。"
                ),
                [
                    "检查相关磁盘剩余空间。",
                    "由用户确认可删除的临时文件或应用缓存。",
                    "重要数据先备份；磁盘错误应先检查健康状态。",
                ],
            )

        elif rule_id == "R005":
            plan = _manual_plan(
                finding,
                "内存不足时自动结束进程可能导致未保存数据丢失。",
                [
                    "检查任务管理器中的内存占用。",
                    "确认高占用进程及其所属应用。",
                    "保存工作后由用户决定是否关闭应用。",
                ],
            )

        elif rule_id == "R007":
            plan = _manual_plan(
                finding,
                (
                    "权限问题需要确认实际运行账户和资源访问策略，"
                    "不应自动提升权限或放宽系统访问控制。"
                ),
                [
                    "检查当前程序运行账户。",
                    "核对目标文件、目录或服务的访问权限。",
                    "仅授予完成任务所需的最小权限。",
                ],
            )

        elif rule_id == "R002":
            plan = _manual_plan(
                finding,
                (
                    "程序崩溃需要结合崩溃模块、堆栈、版本和转储文件定位。"
                    "自动重启可能掩盖问题或丢失现场。"
                ),
                [
                    "保留崩溃时间和原始日志。",
                    "检查程序名称、异常代码和故障模块。",
                    "检查 Windows 应用程序错误事件及相关故障记录。",
                    "如有崩溃转储文件，保留文件供进一步分析。",
                    "确认数据已保存后再由用户手动重启应用。",
                ],
            )

        else:
            plan = _manual_plan(
                finding,
                str(
                    finding.get(
                        "possible_cause",
                        "当前规则库无法确定具体原因。",
                    )
                ),
                [
                    "查看完整原始日志和相关系统事件。",
                    "确认故障是否可以稳定复现。",
                    "在原因明确并准备好回滚方案后再制定自动修复。",
                ],
            )

        plans.append(plan)

    return plans
