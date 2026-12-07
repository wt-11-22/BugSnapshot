"""报告 HTML 表格结构回归测试。

防止再次出现"表头列数与实际数据列数不一致"的问题：
这类 bug 不会让测试失败，但会让用户看到的报告表格错位。
"""

import re
import tempfile
import unittest
from pathlib import Path

from report.generator import generate_html_report


HEADER_COUNTS = {
    "analysis-table": 15,
    "event-table": 7,
    "timeline-table": 6,
    "correlation-table": 10,
}


def _count_header_columns(html, table_class):
    """统计指定表格首个表头行的 <th> 数量。"""
    match = re.search(
        r'<table class="{}">\s*<tr>(.*?)</tr>'.format(
            re.escape(table_class)
        ),
        html,
        re.DOTALL,
    )
    if not match:
        return None
    return len(re.findall(r"<th>", match.group(1)))


def _count_body_columns(html, table_class):
    """统计指定表格首个数据行的 <td> 数量（跳过表头行）。"""
    match = re.search(
        r'<table class="{}">\s*<tr>.*?</tr>\s*(<tr.*?</tr>)'.format(
            re.escape(table_class)
        ),
        html,
        re.DOTALL,
    )
    if not match:
        return None
    return len(re.findall(r"<td", match.group(1)))


class ReportTableStructureTests(unittest.TestCase):

    def setUp(self):
        self.session = {
            "id": "20260101_000000_000",
            "started_at": "2026-01-01T00:00:00",
            "ended_at": "2026-01-01T00:01:00",
            "fault_at": "2026-01-01T00:00:30",
            "system_info": {"os": "Windows"},
            "events": [
                {
                    "time": "2026-01-01 00:00:25",
                    "event_id": "7000",
                    "level": "错误",
                    "source": "Service Control Manager",
                    "log": "System",
                    "message": "服务 jwNetfilter 启动失败。",
                },
                {
                    "time": "2026-01-01 00:00:28",
                    "event_id": "1000",
                    "level": "错误",
                    "source": "Application Error",
                    "log": "Application",
                    "message": "Application crash faulting application.",
                },
            ],
            "logs": [
                {
                    "name": "app.log",
                    "content": (
                        "2026-01-01 00:00:26 ERROR 数据库连接失败\n"
                        "2026-01-01 00:00:27 WARNING 网络连接超时\n"
                    ),
                }
            ],
            "notes": [],
        }

    def _render(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            generate_html_report(self.session, out)
            return out.read_text(encoding="utf-8")

    def test_header_column_counts_match_design(self):
        """四个带行样式表的表头列数应符合预期设计。"""
        html = self._render()
        for table_class, expected in HEADER_COUNTS.items():
            with self.subTest(table=table_class):
                self.assertEqual(
                    _count_header_columns(html, table_class),
                    expected,
                    "{} 表头列数不符".format(table_class),
                )

    def test_analysis_table_header_matches_body(self):
        """自动故障分析表：表头列数 == 数据行列数。"""
        html = self._render()
        self.assertEqual(
            _count_header_columns(html, "analysis-table"),
            _count_body_columns(html, "analysis-table"),
        )

    def test_event_table_header_matches_body(self):
        """Windows 原始事件表：表头列数 == 数据行列数。"""
        html = self._render()
        self.assertEqual(
            _count_header_columns(html, "event-table"),
            _count_body_columns(html, "event-table"),
        )

    def test_empty_report_header_matches_placeholder_colspan(self):
        """无数据时占位行的 colspan 应等于表头列数。"""
        self.session["events"] = []
        self.session["logs"] = []
        html = self._render()

        for table_class, expected in HEADER_COUNTS.items():
            with self.subTest(table=table_class):
                placeholder = re.search(
                    r'<table class="{}">\s*<tr>.*?</tr>\s*'
                    r'<tr><td colspan="(\d+)"'.format(
                        re.escape(table_class)
                    ),
                    html,
                    re.DOTALL,
                )
                if placeholder:
                    self.assertEqual(int(placeholder.group(1)), expected)


if __name__ == "__main__":
    unittest.main()
