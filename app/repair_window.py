
"""基于历史诊断任务的受控修复中心。

功能：
1. 分析历史诊断任务中的 Windows 事件和程序日志。
2. 展示故障线索、结构化信息和原始证据。
3. 支持重新分析当前历史记录。
4. 展示修复执行历史和故障验证状态。
5. 只有白名单动作允许在用户确认后执行。
6. R001 增加 Windows 服务深度只读检测。

安全原则：
- 不过滤已知问题。
- 不执行日志中的任意命令。
- 不自动重启 Windows 服务或崩溃程序。
- 执行成功不代表原故障已经解决。
- R001 深度检测只读取配置和文件信息。
"""

import re
import threading
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import ttk, messagebox

from analysis.rule_engine import analyze_faults
from report.generator import parse_log_lines
from repair.planner import build_repair_plans
from repair.executor import execute_repair_plan
from repair.service_inspector import (
    extract_service_name,
    inspect_service,
)
from repair.verifier import (
    build_verification,
    SUGGESTED_RESOLVED,
)
from collector.event_collector import collect_windows_events
from storage.database import (
    save_repair_record,
    list_repair_records,
    save_verification_check,
    list_verification_checks,
)


ACTION_NAMES = {
    "flush_dns_cache": "清理本机 Windows DNS 解析缓存",
}

VERIFY_SUGGESTION_LABELS = {
    "resolved": "建议：可能已解决（仍需人工确认）",
    "unresolved": "建议：仍未解决",
    "inconclusive": "建议：数据不足，无法判断",
}


def _display(value, default="原始记录未提供"):
    """格式化空字段。"""
    if value is None or str(value).strip() == "":
        return default
    return str(value)


def _extract_service_information(text):
    """从原始证据中提取服务信息，不猜测缺失字段。"""

    text = str(text or "")

    patterns = {
        "服务名称": (
            r"(?:service name|服务名称)\s*[:：]\s*([^\r\n]+)",
        ),
        "服务类型": (
            r"(?:service type|服务类型)\s*[:：]\s*([^\r\n]+)",
        ),
        "启动类型": (
            r"(?:start type|启动类型)\s*[:：]\s*([^\r\n]+)",
        ),
        "ImagePath": (
            r"(?:ImagePath|image path|映像路径)\s*[:：]\s*([^\r\n]+)",
        ),
        "故障文件路径": (
            r"(?:binary path|文件路径|驱动路径)\s*[:：]\s*([^\r\n]+)",
        ),
    }

    result = {}

    for label, expressions in patterns.items():
        found = ""

        for expression in expressions:
            match = re.search(expression, text, re.IGNORECASE)
            if match:
                found = match.group(1).strip()
                break

        result[label] = found

    return result


def _format_execution_status(record):
    """显示修复动作的执行状态。"""

    status = record.get("execution_status")

    if status == "success":
        return "执行成功"
    if status == "failed":
        return "执行失败"
    if status == "cancelled":
        return "用户取消"

    return "执行状态未记录"


def _format_verification_status(record):
    """显示原故障的验证状态。"""

    status = record.get("verification_status")

    mapping = {
        "resolved": "已确认解决",
        "unresolved": "确认仍未解决",
        "pending_manual": "待人工验证",
        "verification_failed": "验证失败",
        "unverified": "尚未验证",
    }

    return mapping.get(status, "验证状态未记录")


class RepairCenter(tk.Toplevel):

    def __init__(self, parent, session):
        super().__init__(parent)

        self.parent = parent
        self.session = session
        self.plans = []
        self._closing = False
        self._working = False
        self._verifying = False
        self._last_repair = None  # {"plan": ..., "executed_at": datetime}

        self.title("BugSnapshot - 故障修复中心")
        self.geometry("1050x740")
        self.minsize(820, 580)
        self.transient(parent)

        self.protocol("WM_DELETE_WINDOW", self._close_window)

        self._build_ui()
        self._load_plans()

    # =====================================================
    # 界面
    # =====================================================

    def _build_ui(self):

        header = ttk.Frame(self, padding=12)
        header.pack(fill="x")

        ttk.Label(
            header,
            text="故障修复中心",
            font=("Microsoft YaHei UI", 16, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            header,
            text=(
                "根据当前历史诊断记录分析故障，展示证据和修复建议。"
                "只有白名单动作可以在你确认后执行。"
            ),
            wraplength=950,
        ).pack(anchor="w", pady=(5, 0))

        ttk.Label(
            header,
            text="任务编号：{}".format(
                _display(self.session.get("id"), "未知")
            ),
        ).pack(anchor="w", pady=(5, 0))

        body = ttk.Frame(self, padding=(12, 4))
        body.pack(fill="both", expand=True)

        left = ttk.LabelFrame(
            body,
            text="检测到的故障与修复方案",
            padding=8,
        )
        left.pack(side="left", fill="y", padx=(0, 8))

        self.plan_list = tk.Listbox(
            left,
            width=43,
            height=25,
            exportselection=False,
            font=("Microsoft YaHei UI", 9),
        )
        self.plan_list.pack(
            side="left",
            fill="both",
            expand=True,
        )

        list_scrollbar = ttk.Scrollbar(
            left,
            orient="vertical",
            command=self.plan_list.yview,
        )
        list_scrollbar.pack(side="right", fill="y")

        self.plan_list.configure(
            yscrollcommand=list_scrollbar.set
        )

        self.plan_list.bind(
            "<<ListboxSelect>>",
            self._show_selected,
        )

        right = ttk.LabelFrame(
            body,
            text="故障证据与方案详情",
            padding=8,
        )
        right.pack(side="right", fill="both", expand=True)

        self.details = tk.Text(
            right,
            wrap="word",
            state="disabled",
            font=("Microsoft YaHei UI", 9),
            padx=8,
            pady=8,
        )
        self.details.pack(
            side="left",
            fill="both",
            expand=True,
        )

        details_scrollbar = ttk.Scrollbar(
            right,
            orient="vertical",
            command=self.details.yview,
        )
        details_scrollbar.pack(side="right", fill="y")

        self.details.configure(
            yscrollcommand=details_scrollbar.set
        )

        footer = ttk.Frame(self, padding=12)
        footer.pack(fill="x")

        self.execute_button = ttk.Button(
            footer,
            text="确认并执行选中的修复",
            command=self._confirm_and_execute,
            state="disabled",
        )
        self.execute_button.pack(side="left")

        self.refresh_button = ttk.Button(
            footer,
            text="重新分析当前记录",
            command=self._refresh_plans,
        )
        self.refresh_button.pack(side="left", padx=(8, 0))

        self.history_button = ttk.Button(
            footer,
            text="刷新修复历史",
            command=self._refresh_history,
        )
        self.history_button.pack(side="left", padx=(8, 0))

        self.verify_button = ttk.Button(
            footer,
            text="修复后自动复核",
            command=self._auto_verify,
            state="disabled",
        )
        self.verify_button.pack(side="left", padx=(8, 0))

        ttk.Button(
            footer,
            text="关闭",
            command=self._close_window,
        ).pack(side="right")

        self.status_label = ttk.Label(
            self,
            text="就绪",
            anchor="w",
            padding=(12, 0, 12, 8),
        )
        self.status_label.pack(fill="x")

    # =====================================================
    # 状态和详情显示
    # =====================================================

    def _set_status(self, text):
        if self._closing:
            return

        self.status_label.configure(text=text)

    def _set_details(self, value):

        if self._closing:
            return

        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", value)
        self.details.configure(state="disabled")

    def _append_details(self, value):

        if self._closing:
            return

        self.details.configure(state="normal")
        self.details.insert("end", value)
        self.details.see("end")
        self.details.configure(state="disabled")

    def _selected_plan(self):

        selection = self.plan_list.curselection()

        if not selection:
            return None

        index = selection[0]

        if index < 0 or index >= len(self.plans):
            return None

        return self.plans[index]

    # =====================================================
    # 分析历史记录
    # =====================================================

    def _load_plans(self):

        if self._closing:
            return

        self.plan_list.delete(0, "end")
        self.plans = []

        self.execute_button.configure(state="disabled")

        try:
            log_records, _ = parse_log_lines(
                self.session.get("logs", [])
            )

            findings = analyze_faults(
                self.session.get("events", []),
                log_records,
                self.session.get("fault_at"),
            )

            self.plans = build_repair_plans(findings)

        except Exception as exc:

            self._set_details(
                "分析失败\n\n"
                "无法从当前历史诊断记录生成修复方案。\n\n"
                "错误信息：\n{}".format(exc)
            )

            self._set_status("分析失败")

            messagebox.showerror(
                "分析失败",
                "无法从这条诊断记录生成修复方案：\n{}".format(exc),
                parent=self,
            )
            return

        if not self.plans:

            self.plan_list.insert(
                "end",
                "没有识别到可分析的错误或警告线索",
            )

            self._set_details(
                "当前诊断记录没有可供修复中心分析的错误或警告线索。\n\n"
                "请确认导入日志包含时间戳和 ERROR/WARNING 等级，"
                "或采集到了相关 Windows 事件。"
            )

            self._set_status("分析完成：没有发现可展示的故障线索")
            return

        for plan in self.plans:

            if plan.get("executable"):
                status = "可执行·低风险"
            else:
                status = "人工排查"

            known_label = plan.get("known_issue_label")

            if plan.get("known_issue") and known_label:
                status += "·{}".format(known_label)

            title = plan.get("title", "未命名方案")

            self.plan_list.insert(
                "end",
                "[{}] {}".format(status, title),
            )

        self.plan_list.selection_set(0)
        self.plan_list.activate(0)
        self._show_selected()

        self._set_status(
            "分析完成：共保留 {} 条故障线索".format(
                len(self.plans)
            )
        )

    def _refresh_plans(self):

        if self._working:
            messagebox.showwarning(
                "暂时不能刷新",
                "当前有修复操作正在执行，请等待完成。",
                parent=self,
            )
            return

        self._load_plans()

    # =====================================================
    # R001 Windows 服务深度只读检测
    # =====================================================

    def _inspect_r001_service(self, plan):
        """实时读取 Windows 服务配置和深度文件信息。"""

        evidence = str(plan.get("evidence") or "")

        service_name = extract_service_name(evidence)

        if not service_name:
            service_info = _extract_service_information(evidence)
            service_name = service_info.get("服务名称", "")

        if not service_name:
            return [
                "=" * 48,
                "三、Windows 服务深度只读检测",
                "=" * 48,
                "",
                "未能从原始证据中提取服务名称。",
                "",
            ]

        result = inspect_service(service_name)

        lines = [
            "=" * 48,
            "三、Windows 服务深度只读检测",
            "=" * 48,
            "",
            "检测范围：当前 Windows 系统",
            "检测方式：注册表、服务状态和文件信息只读查询",
            "",
            "历史证据提取的服务名称：{}".format(service_name),
            "",
        ]

        if not result.get("success"):
            lines.extend([
                "检测失败：{}".format(
                    _display(result.get("error"))
                ),
                "",
            ])
            return lines

        lines.extend([
            "服务名称：{}".format(
                _display(result.get("service_name"))
            ),
            "显示名称：{}".format(
                _display(result.get("display_name"))
            ),
            "服务类型：{}".format(
                _display(result.get("service_type"))
            ),
            "启动类型：{}".format(
                _display(result.get("start_type"))
            ),
            "当前服务状态：{}".format(
                _display(result.get("state"))
            ),
            "",
            "注册表原始 ImagePath：",
            _display(result.get("image_path")),
            "",
            "识别出的实际文件路径：",
            _display(result.get("file_path")),
            "",
            "驱动文件检查结果：",
            _display(result.get("file_status")),
            "",
            "文件存在性结论：{}".format(
                "已确认文件存在"
                if result.get("file_exists") is True
                else (
                    "已确认文件不存在"
                    if result.get("file_exists") is False
                    else "无法确认"
                )
            ),
            "",
            "父目录是否存在：{}".format(
                "是"
                if result.get("parent_exists") is True
                else (
                    "否"
                    if result.get("parent_exists") is False
                    else "无法确认"
                )
            ),
            "文件只读打开检查：{}".format(
                "通过"
                if result.get("file_readable") is True
                else (
                    "失败"
                    if result.get("file_readable") is False
                    else "未能确认"
                )
            ),
            "文件大小：{}".format(
                (
                    "{} 字节".format(
                        result["file_size_bytes"]
                    )
                    if result.get("file_size_bytes") is not None
                    else "未能获取"
                )
            ),
            "最后修改时间：{}".format(
                _display(result.get("file_modified_time"))
            ),
            "",
            "路径编码异常：{}".format(
                "是"
                if result.get("path_encoding_issue")
                else "未检测到"
            ),
            "实际路径与注册表解析路径一致：{}".format(
                "是"
                if result.get("path_matches_registry") is True
                else (
                    "否"
                    if result.get("path_matches_registry") is False
                    else "无法比较"
                )
            ),
            "",
            "深度诊断发现：",
        ])

        findings = result.get("diagnostic_findings", [])

        if findings:
            for index, finding in enumerate(findings, 1):
                lines.append("{}. {}".format(index, finding))
        else:
            lines.append("没有生成额外诊断线索。")

        lines.extend([
            "",
            "重要说明：",
            "1. 上述配置是当前系统实时读取结果。",
            "2. 它不代表故障发生时的历史配置。",
            "3. 注册表原始 ImagePath 未被修改。",
            "4. 文件检查仅读取文件信息和少量内容。",
            "5. 本功能不会启动、停止或重启服务。",
            "6. 本功能不会修改注册表或删除文件。",
            "7. 检测到路径异常不代表已经确认故障根因。",
            "",
        ])

        if result.get("error"):
            lines.extend([
                "其他检测信息：",
                result["error"],
                "",
            ])

        return lines

    # =====================================================
    # 故障信息展示
    # =====================================================

    def _show_selected(self, event=None):

        plan = self._selected_plan()

        if not plan:
            self.execute_button.configure(state="disabled")
            return

        lines = []

        lines.extend([
            "=" * 48,
            "一、故障基本信息",
            "=" * 48,
            "",
            "方案：{}".format(
                _display(plan.get("title"))
            ),
            "规则编号：{}".format(
                _display(plan.get("rule_id"))
            ),
            "规则名称：{}".format(
                _display(plan.get("rule_name"))
            ),
            "风险等级：{}".format(
                _display(plan.get("risk"))
            ),
            "执行权限：{}".format(
                "用户确认后允许执行"
                if plan.get("executable")
                else "仅提供人工排查建议"
            ),
            "诊断来源：{}".format(
                _display(plan.get("source"))
            ),
            "事件编号：{}".format(
                _display(plan.get("event_id"))
            ),
            "日志类别：{}".format(
                _display(plan.get("log"))
            ),
            "",
        ])

        # 已知问题标记：保留并明确显示，不隐藏。
        lines.append("已知问题状态：")

        if plan.get("known_issue"):
            lines.append(
                "是 - {}".format(
                    _display(
                        plan.get("known_issue_label"),
                        "已标记为已知问题",
                    )
                )
            )
        else:
            lines.append("否 / 未标记为已知问题")

        lines.extend([
            "已知问题编号：{}".format(
                _display(plan.get("known_issue_id"))
            ),
            "",
        ])

        # 发生时间和重复次数。
        lines.extend([
            "=" * 48,
            "二、发生时间与重复情况",
            "=" * 48,
            "",
            "首次发生：{}".format(
                _display(plan.get("first_time"))
            ),
            "最近发生：{}".format(
                _display(plan.get("last_time"))
            ),
            "重复次数：{}".format(
                _display(plan.get("count"), "未统计")
            ),
            "距离故障标记时间：{}".format(
                (
                    "{} 秒".format(plan["nearest_seconds"])
                    if plan.get("nearest_seconds") is not None
                    else "未计算"
                )
            ),
            "",
        ])

        # R001：实时深度只读检测。
        if plan.get("rule_id") == "R001":
            lines.extend(
                self._inspect_r001_service(plan)
            )

        # R002：程序崩溃信息。
        if plan.get("rule_id") == "R002":

            lines.extend([
                "=" * 48,
                "三、程序崩溃信息",
                "=" * 48,
                "",
                "程序名称：{}".format(
                    _display(plan.get("application_name"))
                ),
                "异常代码：{}".format(
                    _display(plan.get("exception_code"))
                ),
                "故障模块：{}".format(
                    _display(plan.get("faulting_module"))
                ),
                "",
                "说明：",
                "故障模块只有在原始日志提供时才会显示。",
                "当前修复中心不会自动重启崩溃程序。",
                "",
            ])

        # 诊断分析。
        lines.extend([
            "=" * 48,
            "四、诊断分析",
            "=" * 48,
            "",
            "判断依据：",
            _display(plan.get("reason")),
            "",
            "可能原因：",
            _display(plan.get("possible_cause")),
            "",
            "诊断可信度：{}".format(
                _display(plan.get("confidence"))
            ),
            "",
            "诊断依据摘要：",
            _display(plan.get("basis")),
            "",
            "诊断建议：",
            _display(plan.get("recommendation")),
            "",
        ])

        # 修复建议。
        lines.extend([
            "=" * 48,
            "五、修复方案",
            "=" * 48,
            "",
            "建议步骤：",
        ])

        steps = plan.get("steps", [])

        if steps:
            lines.extend(
                "{}. {}".format(index, step)
                for index, step in enumerate(steps, 1)
            )
        else:
            lines.append("当前没有提供具体步骤。")

        lines.extend([
            "",
            "注意事项：",
            _display(plan.get("notice")),
            "",
        ])

        # 原始证据。
        lines.extend([
            "=" * 48,
            "六、原始诊断证据",
            "=" * 48,
            "",
            _display(
                plan.get("evidence"),
                "当前诊断记录没有提供原始消息。",
            ),
            "",
        ])

        # 修复历史。
        lines.extend([
            "=" * 48,
            "七、修复操作历史",
            "=" * 48,
            "",
        ])

        history = self._get_repair_history()

        if not history:
            lines.append("当前任务还没有修复操作记录。")
        else:

            for record in history:

                payload = record.get("payload", {})

                lines.extend([
                    "记录编号：{}".format(
                        record.get("id", "")
                    ),
                    "操作时间：{}".format(
                        record.get("created_at", "")
                    ),
                    "规则编号：{}".format(
                        record.get("rule_id", "")
                    ),
                    "操作名称：{}".format(
                        _display(
                            payload.get("plan_title"),
                            record.get("action", ""),
                        )
                    ),
                    "执行状态：{}".format(
                        _format_execution_status(record)
                    ),
                    "故障验证状态：{}".format(
                        _format_verification_status(record)
                    ),
                    "执行输出：{}".format(
                        _display(payload.get("output"))
                    ),
                    "验证说明：{}".format(
                        _display(payload.get("verification"))
                    ),
                    "-" * 36,
                ])

        # 修复后自动复核历史。
        checks = self._get_verification_history()
        lines.extend([
            "",
            "=" * 48,
            "修复后自动复核记录",
            "=" * 48,
            "",
        ])
        if not checks:
            lines.append("当前任务还没有自动复核记录。")
        else:
            for check in checks:
                payload = check.get("payload", {})
                label = VERIFY_SUGGESTION_LABELS.get(
                    check.get("suggested_status"), "建议：无法判断"
                )
                lines.extend([
                    "复核编号：{}".format(check.get("id", "")),
                    "复核时间：{}".format(check.get("created_at", "")),
                    "规则编号：{}".format(check.get("rule_id", "")),
                    "复核建议：{}".format(label),
                    "修复前线索：{} 条；修复后线索：{} 条".format(
                        payload.get("baseline_count", 0),
                        payload.get("after_count", 0),
                    ),
                    "判断依据：{}".format(
                        _display(payload.get("reason"))
                    ),
                    "用户确认：{}".format(
                        "已确认解决" if payload.get("confirmed_by_user")
                        and payload.get("user_status") == "resolved"
                        else (
                            "未确认解决"
                            if payload.get("confirmed_by_user")
                            else "尚未确认"
                        )
                    ),
                    "-" * 36,
                ])

        self._set_details("\n".join(lines))

        self.execute_button.configure(
            state=(
                "normal"
                if plan.get("executable") and not self._working
                else "disabled"
            )
        )

    def _get_repair_history(self):

        try:
            return list_repair_records(
                self.session.get("id", "")
            )
        except Exception as exc:
            self._set_status(
                "读取修复历史失败：{}".format(exc)
            )
            return []

    def _get_verification_history(self):

        try:
            return list_verification_checks(
                self.session.get("id", "")
            )
        except Exception as exc:
            self._set_status(
                "读取复核记录失败：{}".format(exc)
            )
            return []

    def _refresh_history(self):

        if self._closing:
            return

        self._show_selected()

        self._set_status("修复历史已刷新")

    # =====================================================
    # 用户确认与执行
    # =====================================================

    def _confirmation_text(self, plan):

        action = plan.get("action")

        if action == "flush_dns_cache":

            return (
                "即将执行以下操作：\n\n"
                "清理本机 Windows DNS 解析缓存。\n\n"
                "执行方式：Windows 内置命令 ipconfig /flushdns。\n\n"
                "不会修改 DNS 服务器地址、网卡配置、路由或用户文件。\n\n"
                "执行后仍需重新测试原来失败的域名或程序。\n\n"
                "是否确认执行？"
            )

        return (
            "当前修复动作不在界面确认白名单说明中。\n\n"
            "为保护系统，本次操作不会执行。"
        )

    def _confirm_and_execute(self):

        plan = self._selected_plan()

        if not plan or not plan.get("executable"):

            messagebox.showwarning(
                "不能自动执行",
                "该方案仅提供人工排查建议。",
                parent=self,
            )
            return

        if self._working:
            return

        action = plan.get("action")

        if action not in ACTION_NAMES:

            messagebox.showerror(
                "安全限制",
                "该修复动作不在当前白名单中，不能执行。",
                parent=self,
            )
            return

        confirmed = messagebox.askyesno(
            "确认执行修复",
            self._confirmation_text(plan),
            parent=self,
        )

        if not confirmed:
            return

        self._working = True

        self.execute_button.configure(state="disabled")
        self.refresh_button.configure(state="disabled")
        self.history_button.configure(state="disabled")

        self._append_details(
            "\n\n"
            + "=" * 48
            + "\n修复执行中\n"
            + "=" * 48
            + "\n\n正在执行：{}\n".format(
                ACTION_NAMES.get(action, action)
            )
            + "\n请等待执行结果，不要关闭程序。"
        )

        self._set_status("修复操作执行中……")

        worker = threading.Thread(
            target=self._execute_worker,
            args=(plan,),
            daemon=True,
        )

        worker.start()

    # =====================================================
    # 后台执行与审计
    # =====================================================

    def _execute_worker(self, plan):

        try:

            result = execute_repair_plan(
                plan,
                approved=True,
            )

        except Exception as exc:

            result = {
                "success": False,
                "execution_status": "failed",
                "verification_status": "unverified",
                "approved": True,
                "action": plan.get("action"),
                "return_code": None,
                "output": str(exc),
                "verification": (
                    "未能完成修复，原故障尚未验证。"
                ),
            }

        try:

            save_repair_record(
                self.session.get("id", ""),
                plan,
                result,
            )

        except Exception as exc:

            result["audit_warning"] = (
                "修复记录保存失败：{}".format(exc)
            )

        try:

            self.after(
                0,
                lambda p=plan, r=result: self._execution_done(p, r),
            )

        except (RuntimeError, tk.TclError):
            # 窗口已经关闭，不再更新界面。
            pass

    def _execution_done(self, plan, result):

        if self._closing:
            return

        self._working = False

        self.refresh_button.configure(state="normal")
        self.history_button.configure(state="normal")

        # 只有执行成功的白名单动作才允许自动复核。
        if result.get("success"):
            self._last_repair = {
                "plan": plan,
                "executed_at": datetime.now(),
            }
            self.verify_button.configure(state="normal")
        else:
            self._last_repair = None
            self.verify_button.configure(state="disabled")

        if result.get("success"):
            status = "执行成功"
        elif result.get("execution_status") == "cancelled":
            status = "用户取消"
        else:
            status = "执行失败"

        lines = [
            "",
            "=" * 48,
            "八、修复执行结果",
            "=" * 48,
            "",
            "操作：{}".format(
                ACTION_NAMES.get(
                    result.get("action"),
                    result.get("action", "未知操作"),
                )
            ),
            "执行结果：{}".format(status),
            "返回代码：{}".format(
                _display(result.get("return_code"), "无")
            ),
            "",
            "命令输出：",
            _display(result.get("output")),
            "",
            "故障验证状态：{}".format(
                _format_verification_status(result)
            ),
            "",
            "验证说明：",
            _display(result.get("verification")),
        ]

        if result.get("audit_warning"):
            lines.extend([
                "",
                "审计警告：",
                result["audit_warning"],
            ])

        self._append_details("\n".join(lines))

        # 执行后不自动再次执行同一方案。
        self.execute_button.configure(state="disabled")

        self._set_status(
            "{}；原故障仍需根据验证状态确认".format(status)
        )

        messagebox.showinfo(
            "修复执行结果",
            "{}。\n\n执行成功不代表故障已经解决。\n\n{}".format(
                status,
                result.get(
                    "verification",
                    "请人工验证原故障是否解决。",
                ),
            ),
            parent=self,
        )

    # =====================================================
    # 修复后自动复核（Verification Loop）
    # =====================================================

    def _auto_verify(self):
        """采集修复后的新事件，对比同类异常线索是否仍存在。"""
        if self._working or self._verifying:
            messagebox.showwarning(
                "暂时不能复核",
                "请等待当前操作完成。",
                parent=self,
            )
            return

        if not self._last_repair:
            messagebox.showinfo(
                "无法复核",
                "请先成功执行一次白名单修复操作。",
                parent=self,
            )
            return

        plan = self._last_repair["plan"]

        # 复核依赖明确的规则编号，否则无法建立基线。
        if not str(plan.get("rule_id", "")).strip():
            messagebox.showinfo(
                "无法复核",
                "当前修复方案没有关联规则编号，无法自动复核。",
                parent=self,
            )
            return

        confirmed = messagebox.askyesno(
            "修复后自动复核",
            (
                "将重新采集本机最近 10 分钟的 Windows 事件，\n"
                "用同一套规则检查修复前出现的同类异常是否仍存在。\n\n"
                "复核只读取系统事件，不会修改任何配置。\n"
                "结果仅为建议，最终仍需你人工确认。\n\n"
                "是否现在开始复核？"
            ),
            parent=self,
        )
        if not confirmed:
            return

        self._verifying = True
        self.verify_button.configure(state="disabled")
        self.refresh_button.configure(state="disabled")
        self.history_button.configure(state="disabled")
        self._set_status("正在采集修复后的事件并进行复核……")
        self._append_details(
            "\n\n" + "=" * 48
            + "\n修复后自动复核\n" + "=" * 48
            + "\n正在采集最近 10 分钟的 Windows 事件，请稍候……"
        )

        worker = threading.Thread(
            target=self._verify_worker,
            args=(plan, self._last_repair["executed_at"]),
            daemon=True,
        )
        worker.start()

    def _verify_worker(self, plan, executed_at):
        """后台执行复核采集与对比。"""
        result = None
        try:
            # 采集修复时刻前后的一小段窗口：以修复时刻为终点，
            # 向前回溯 3 分钟以覆盖修复命令执行前后的事件。
            start = executed_at - timedelta(minutes=3)
            end = datetime.now() + timedelta(minutes=1)

            events = collect_windows_events(start, end)

            result = build_verification(
                session=self.session,
                plan=plan,
                after_events=events,
                after_log_records=[],
                after_since=executed_at.isoformat(timespec="seconds"),
            )
            result["verified_at"] = datetime.now().isoformat(timespec="seconds")

            try:
                save_verification_check(
                    self.session.get("id", ""),
                    plan,
                    result,
                )
            except Exception as exc:
                result["audit_warning"] = (
                    "复核记录保存失败：{}".format(exc)
                )

        except Exception as exc:
            result = {
                "suggested_status": "inconclusive",
                "reason": "复核过程发生错误：{}".format(exc),
                "notice": "请人工验证原故障是否解决。",
                "rule_id": plan.get("rule_id", ""),
                "plan_title": plan.get("title", ""),
                "baseline_count": 0,
                "after_count": 0,
                "after_data_count": 0,
                "error": True,
            }

        try:
            self.after(
                0,
                lambda p=plan, r=result: self._verify_done(p, r),
            )
        except (RuntimeError, tk.TclError):
            pass

    def _verify_done(self, plan, result):
        """展示复核结果，并请求用户最终确认。"""
        if self._closing:
            return

        self._verifying = False
        self.refresh_button.configure(state="normal")
        self.history_button.configure(state="normal")
        self.verify_button.configure(state="normal")

        suggested = result.get("suggested_status", "inconclusive")
        label = VERIFY_SUGGESTION_LABELS.get(suggested, "建议：无法判断")

        lines = [
            "",
            "-" * 48,
            "复核建议：{}".format(label),
            "-" * 48,
            "复核时间：{}".format(result.get("verified_at", "未知")),
            "修复前同类线索：{} 条".format(
                result.get("baseline_count", 0)
            ),
            "修复后同类线索：{} 条".format(
                result.get("after_count", 0)
            ),
            "修复后采集数据：{} 条".format(
                result.get("after_data_count", 0)
            ),
            "",
            "判断依据：",
            _display(result.get("reason")),
            "",
            "说明：",
            _display(result.get("notice")),
        ]

        if result.get("audit_warning"):
            lines.extend(["", "审计警告：", result["audit_warning"]])

        self._append_details("\n".join(lines))
        self._set_status("复核完成：{}".format(label))

        # 复核只是建议，不自动改写故障验证状态。让用户显式确认。
        user_confirmed = messagebox.askyesno(
            "复核结果",
            "{}\n\n{}\n\n{}\n\n你是否确认原故障已经解决？\n"
            "选择“否”将保留“待人工验证 / 未解决”状态。".format(
                label,
                result.get("reason", ""),
                result.get("notice", ""),
            ),
            parent=self,
        )

        final_status = "resolved" if user_confirmed else "unresolved"
        result["confirmed_by_user"] = True
        result["user_status"] = final_status

        # 更新刚才保存的复核记录，写入用户确认结论。
        try:
            save_verification_check(
                self.session.get("id", ""),
                plan,
                result,
            )
        except Exception:
            pass

        self._append_details(
            "\n你的确认：{}\n".format(
                "已确认故障解决" if user_confirmed else "未确认解决，保留待验证状态"
            )
        )
        self._set_status(
            "复核完成，用户确认：{}".format(
                "已解决" if user_confirmed else "未确认解决"
            )
        )

    # =====================================================
    # 关闭窗口
    # =====================================================

    def _close_window(self):

        if self._working or self._verifying:

            confirmed = messagebox.askyesno(
                "确认关闭",
                (
                    "修复或复核操作可能仍在后台执行。\n\n"
                    "关闭窗口不会保证终止已经启动的系统命令或采集，"
                    "后台结果仍可能写入历史记录。\n\n"
                    "确定关闭窗口吗？"
                ),
                parent=self,
            )

            if not confirmed:
                return

        self._closing = True
        self.destroy()
