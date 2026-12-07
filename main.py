"""BugSnapshot 程序入口。

提供顶层异常兜底：即使图形界面初始化或主循环发生未预期异常，
也会把完整堆栈写入本地崩溃日志，并尽量弹出可读的错误提示，
避免 Windows 下双击运行时"窗口一闪而过且无任何线索"。
"""

import sys
import traceback
from datetime import datetime

CRASH_LOG_NAME = "crash_log.txt"


def _write_crash_log(text):
    """把崩溃信息追加到本地数据目录，返回日志文件路径或 None。"""
    try:
        from storage.paths import DATA_DIR

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        path = DATA_DIR / CRASH_LOG_NAME
        stamp = datetime.now().isoformat(timespec="seconds")
        with open(str(path), "a", encoding="utf-8") as handle:
            handle.write("\n" + "=" * 60 + "\n")
            handle.write("崩溃时间：{}\n".format(stamp))
            handle.write(text)
            handle.write("\n")
        return path
    except Exception:
        return None


def _show_fatal_error(text, log_path):
    """尽量用弹窗提示致命错误；无图形环境时回退到标准错误输出。"""
    detail = text
    if log_path is not None:
        detail += "\n完整信息已写入：\n{}".format(log_path)

    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "BugSnapshot 启动失败",
            "程序发生未预期的错误，已停止运行。\n\n" + detail[:2000],
        )
        root.destroy()
    except Exception:
        sys.stderr.write("BugSnapshot 启动失败：\n" + detail + "\n")


def main():
    try:
        from app.gui import BugSnapshotApp

        app = BugSnapshotApp()
        app.mainloop()
    except Exception:
        text = traceback.format_exc()
        log_path = _write_crash_log(text)
        _show_fatal_error(text, log_path)
        sys.exit(1)


if __name__ == "__main__":
    main()
