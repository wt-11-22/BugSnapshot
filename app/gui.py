
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime, timedelta
from pathlib import Path
import threading
import os
import platform
import webbrowser

from collector.system_info import collect_system_info
from collector.event_collector import collect_windows_events
from collector.log_importer import read_log_file
from report.generator import generate_html_report
from export.zip_exporter import create_diagnostic_zip
from storage.database import save_session, list_sessions, get_session
from storage.paths import REPORTS_DIR

APP_NAME = "BugSnapshot"


class BugSnapshotApp(tk.Tk):

    def __init__(self):
        super().__init__()

        self.title("BugSnapshot - 故障现场采集与诊断助手")
        self.geometry("940x680")
        self.minsize(800, 580)

        self.session = None
        self.imported_logs = []
        self.history_items = []
        self.is_finishing = False
        self.initial_pending = False

        self._build_ui()
        self.refresh_history()

    def _build_ui(self):

        style = ttk.Style(self)

        try:
            style.theme_use("vista")
        except tk.TclError:
            pass

        # 顶部标题
        header = ttk.Frame(self, padding=(18, 16))
        header.pack(fill="x")

        ttk.Label(
            header,
            text="BugSnapshot",
            font=("Microsoft YaHei UI", 21, "bold")
        ).pack(anchor="w")

        ttk.Label(
            header,
            text="Windows 故障现场采集 · 本地诊断 · 报告导出",
            font=("Microsoft YaHei UI", 10)
        ).pack(anchor="w", pady=(4, 0))

        # 本次诊断任务
        actions = ttk.LabelFrame(
            self,
            text="本次诊断任务",
            padding=14
        )
        actions.pack(fill="x", padx=18, pady=8)

        self.status_var = tk.StringVar(value="尚未开始采集")

        ttk.Label(
            actions,
            textvariable=self.status_var
        ).grid(
            row=0,
            column=0,
            columnspan=4,
            sticky="w",
            pady=(0, 10)
        )

        ttk.Button(
            actions,
            text="开始采集",
            command=self.start_capture
        ).grid(row=1, column=0, padx=(0, 8))

        ttk.Button(
            actions,
            text="标记故障发生",
            command=self.mark_fault
        ).grid(row=1, column=1, padx=8)

        ttk.Button(
            actions,
            text="导入程序日志",
            command=self.import_log
        ).grid(row=1, column=2, padx=8)

        ttk.Button(
            actions,
            text="结束采集并生成报告",
            command=self.finish_capture
        ).grid(row=1, column=3, padx=8)

        self.fault_var = tk.StringVar(
            value="故障时间：尚未标记"
        )

        ttk.Label(
            actions,
            textvariable=self.fault_var
        ).grid(
            row=2,
            column=0,
            columnspan=4,
            sticky="w",
            pady=(12, 0)
        )

        # 中间区域
        mid = ttk.Frame(self, padding=(18, 8))
        mid.pack(fill="both", expand=True)

        # 左侧采集内容
        left = ttk.LabelFrame(
            mid,
            text="采集内容",
            padding=12
        )
        left.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 8)
        )

        self.log = tk.Text(
            left,
            wrap="word",
            font=("Consolas", 9),
            height=18,
            state="disabled"
        )
        self.log.pack(fill="both", expand=True)

        # 右侧历史诊断记录
        right = ttk.LabelFrame(
            mid,
            text="历史诊断记录",
            padding=12
        )
        right.pack(side="right", fill="y")

        # 操作按钮放在列表上方
        ttk.Button(
            right,
            text="查看 HTML 报告",
            command=self.open_history_report
        ).pack(fill="x", pady=(0, 6))

        ttk.Button(
            right,
            text="打开 ZIP 诊断包",
            command=self.open_history_zip
        ).pack(fill="x", pady=(0, 6))

        ttk.Button(
            right,
            text="打开故障修复中心",
            command=self.open_repair_center
        ).pack(fill="x", pady=(0, 6))

        ttk.Button(
            right,
            text="刷新历史记录",
            command=self.refresh_history
        ).pack(fill="x", pady=(0, 8))

        # 历史记录列表
        self.history = tk.Listbox(
            right,
            width=34,
            height=15,
            exportselection=False
        )
        self.history.pack(fill="both", expand=True)

        # 双击历史记录打开 HTML 报告
        self.history.bind(
            "<Double-Button-1>",
            self.open_history_report
        )

        # 底部隐私提示
        footer = ttk.Frame(
            self,
            padding=(18, 4, 18, 14)
        )
        footer.pack(fill="x")

        ttk.Label(
            footer,
            text="隐私提示：数据默认保存在本机。导出前请检查日志是否包含密码、令牌或个人信息。",
            foreground="#8a4b08",
            wraplength=880
        ).pack(anchor="w")

    # 写入界面日志
    def write_log(self, message):

        self.log.configure(state="normal")

        self.log.insert(
            "end",
            "[{}] {}\n".format(
                datetime.now().strftime("%H:%M:%S"),
                message
            )
        )

        self.log.see("end")
        self.log.configure(state="disabled")

    # 开始采集
    def start_capture(self):

        if self.session:
            messagebox.showinfo(
                "提示",
                "当前已有采集任务，请先结束本次采集。"
            )
            return

        now = datetime.now()

        self.session = {
            "id": now.strftime("%Y%m%d_%H%M%S_%f")[:-3],
            "started_at": now.isoformat(timespec="seconds"),
            "ended_at": None,
            "fault_at": None,
            "system_info": None,
            "events": [],
            "logs": [],
            "notes": []
        }

        self.imported_logs = []
        self.initial_pending = True

        self.status_var.set(
            "正在采集 · {}".format(self.session["id"])
        )

        self.write_log(
            "已创建诊断任务 {}".format(self.session["id"])
        )

        self.write_log("正在采集系统与硬件基本信息……")

        threading.Thread(
            target=self._collect_initial,
            daemon=True
        ).start()

    # 后台采集系统信息
    def _collect_initial(self):

        try:
            info = collect_system_info()
        except Exception as exc:
            error_message = str(exc)
            self.after(
                0,
                lambda message=error_message: self._initial_done(None, message)
            )
            return

        self.after(
            0,
            lambda: self._initial_done(info, None)
        )

    # 系统信息采集完成
    def _initial_done(self, info, error=None):

        self.initial_pending = False

        if not self.session:
            return

        if error:
            self.session["notes"].append(
                "系统信息采集未完成：" + error
            )
            self.session["system_info"] = {}
            self.write_log("系统信息采集失败：" + error)
            return

        self.session["system_info"] = info or {}

        self.write_log("系统信息采集完成。")

        for key in (
            "os",
            "computer_name",
            "cpu",
            "memory_gb"
        ):
            self.write_log(
                "{}: {}".format(
                    key,
                    info.get(key, "未知")
                )
            )

    # 标记故障发生时间
    def mark_fault(self):

        if not self.session:
            messagebox.showwarning(
                "尚未开始",
                "请先点击“开始采集”。"
            )
            return

        self.session["fault_at"] = datetime.now().isoformat(
            timespec="seconds"
        )

        self.fault_var.set(
            "故障时间：{}".format(
                self.session["fault_at"]
            )
        )

        self.write_log("用户标记故障发生时间。")

    # 导入程序日志
    def import_log(self):

        if not self.session:
            messagebox.showwarning(
                "尚未开始",
                "请先点击“开始采集”。"
            )
            return

        path = filedialog.askopenfilename(
            title="选择程序日志",
            filetypes=[
                ("日志和文本", "*.log *.txt *.json *.err"),
                ("所有文件", "*.*")
            ]
        )

        if not path:
            return

        try:
            item = read_log_file(path)

            self.session["logs"].append(item)

            self.write_log(
                "已导入日志：{}（{} 字符，编码：{}）".format(
                    Path(path).name,
                    len(item["content"]),
                    item.get("encoding_note", "未知")
                )
            )

            messagebox.showinfo(
                "导入成功",
                "已导入：{}\n识别编码：{}\n请在导出前检查是否含有敏感信息。".format(
                    Path(path).name,
                    item.get("encoding_note", "未知")
                )
            )

        except Exception as exc:
            messagebox.showerror(
                "导入失败",
                str(exc)
            )

    # 结束采集
    def finish_capture(self):

        if self.initial_pending:
            messagebox.showinfo(
                "请稍候",
                "系统信息仍在采集中，请等待采集完成后再结束任务。"
            )
            return

        if self.is_finishing:
            messagebox.showinfo(
                "正在处理",
                "当前采集任务正在结束并生成报告，请稍候。"
            )
            return

        if not self.session:
            messagebox.showwarning(
                "尚未开始",
                "当前没有正在进行的采集任务。"
            )
            return

        self.session["ended_at"] = datetime.now().isoformat(
            timespec="seconds"
        )
        self.is_finishing = True

        self.status_var.set(
            "正在收集 Windows 事件并生成报告……"
        )

        self.write_log(
            "正在读取故障时间附近的 Windows 应用程序/系统事件（最多 200 条）……"
        )

        threading.Thread(
            target=self._finish_worker,
            daemon=True
        ).start()

    # 后台收集 Windows 事件
    def _finish_worker(self):

        session = self.session

        fault = (
            session.get("fault_at")
            or session["ended_at"]
        )

        try:
            center = datetime.fromisoformat(fault)

            start = center - timedelta(minutes=10)
            end = center + timedelta(minutes=5)

            events = collect_windows_events(
                start,
                end
            )

            session["events"] = events

            session["notes"].append(
                "Windows 事件采集时间范围：{} 至 {}".format(
                    start.isoformat(),
                    end.isoformat()
                )
            )

            self.after(
                0,
                lambda: self._finish_done(session, None)
            )

        except Exception as exc:

            error_message = str(exc)
            self.after(
                0,
                lambda message=error_message: self._finish_done(session, message)
            )

    # 采集结束并生成报告
    def _finish_done(self, session, error):

        if error:
            session["notes"].append(
                "Windows 事件采集未完成：" + error
            )

            self.write_log(
                "Windows 事件采集失败：" + error
            )

        else:
            self.write_log(
                "Windows 事件采集完成：{} 条。".format(
                    len(session["events"])
                )
            )

        try:
            out_dir = REPORTS_DIR
            out_dir.mkdir(
                parents=True,
                exist_ok=True
            )

            html_path = out_dir / (
                "BugSnapshot_{}.html".format(
                    session["id"]
                )
            )

            zip_path = out_dir / (
                "BugSnapshot_{}.zip".format(
                    session["id"]
                )
            )

            generate_html_report(
                session,
                html_path
            )

            create_diagnostic_zip(
                session,
                html_path,
                zip_path
            )

            save_session(session)

            self.write_log(
                "HTML 报告已生成：" + str(html_path.resolve())
            )

            self.write_log(
                "ZIP 诊断包已生成：" + str(zip_path.resolve())
            )

            self.status_var.set(
                "采集完成 · {}".format(session["id"])
            )

            self.refresh_history()

            messagebox.showinfo(
                "诊断完成",
                "报告已生成：\n{}\n\n诊断包：\n{}\n\n导出前请检查敏感信息。".format(
                    html_path.resolve(),
                    zip_path.resolve()
                )
            )

            self.session = None

        except Exception as exc:

            messagebox.showerror(
                "生成报告失败",
                str(exc)
            )

            self.status_var.set("报告生成失败")

        finally:
            self.is_finishing = False


    # 打开历史诊断任务对应的故障修复中心
    def open_repair_center(self):

        item = self.get_selected_history()
        if not item:
            return

        session = get_session(item["id"])
        if not session:
            messagebox.showerror(
                "读取失败",
                "无法读取该诊断任务的完整数据，请检查本地数据库。"
            )
            return

        try:
            from app.repair_window import RepairCenter
            RepairCenter(self, session)
        except Exception as exc:
            messagebox.showerror(
                "打开失败",
                "无法打开故障修复中心：\n{}".format(exc)
            )

    # 刷新历史记录
    def refresh_history(self):

        self.history.delete(0, "end")

        self.history_items = list_sessions()

        for item in self.history_items:

            self.history.insert(
                "end",
                "{}  {}".format(
                    item.get("id", ""),
                    item.get("started_at", "")
                )
            )

    # 获取当前选中的历史记录
    def get_selected_history(self):

        selection = self.history.curselection()

        if not selection:
            messagebox.showwarning(
                "尚未选择",
                "请先在历史诊断记录中选择一条记录。"
            )
            return None

        index = selection[0]

        if index >= len(self.history_items):
            messagebox.showerror(
                "读取失败",
                "历史记录列表状态异常，请刷新后重试。"
            )
            return None

        return self.history_items[index]

    # 打开历史 HTML 报告
    def open_history_report(self, event=None):

        item = self.get_selected_history()

        if not item:
            return

        report_path = REPORTS_DIR / "BugSnapshot_{}.html".format(item["id"])

        if not report_path.exists():

            messagebox.showwarning(
                "报告不存在",
                "没有找到这条记录对应的 HTML 报告：\n{}".format(
                    report_path.resolve()
                )
            )
            return

        target = str(report_path.resolve())

        try:
            # Windows 使用文件关联打开；其他平台回退到默认浏览器。
            if platform.system() == "Windows" and hasattr(os, "startfile"):
                os.startfile(target)
            else:
                webbrowser.open("file:///" + target.lstrip("/"))

            self.write_log("已请求打开历史报告：" + target)

        except Exception as exc:

            messagebox.showerror(
                "打开失败",
                "无法打开 HTML 报告：\n{}".format(exc)
            )

    # 打开历史 ZIP 诊断包
    def open_history_zip(self):

        item = self.get_selected_history()

        if not item:
            return

        zip_path = REPORTS_DIR / "BugSnapshot_{}.zip".format(item["id"])

        if not zip_path.exists():

            messagebox.showwarning(
                "诊断包不存在",
                "没有找到这条记录对应的 ZIP 文件：\n{}".format(
                    zip_path.resolve()
                )
            )
            return

        target = str(zip_path.resolve())

        try:
            # ZIP 诊断包最适合用系统文件管理器打开。
            if platform.system() == "Windows" and hasattr(os, "startfile"):
                os.startfile(target)
            else:
                # 非 Windows 下打开所在目录，提示用户手动查看。
                webbrowser.open("file:///" + str(zip_path.parent).lstrip("/"))

            self.write_log("已请求打开历史诊断包：" + target)

        except Exception as exc:

            messagebox.showerror(
                "打开失败",
                "无法打开 ZIP 诊断包：\n{}".format(exc)
            )


if __name__ == "__main__":

    app = BugSnapshotApp()
    app.mainloop()
