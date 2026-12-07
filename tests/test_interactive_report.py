"""交互式 HTML 报告测试。"""

import re
import tempfile
import unittest
from pathlib import Path

from report.generator import generate_html_report
from report.interactive import (
    build_nav,
    build_toolbar,
    build_correlation_graph,
)


def _session():
    return {
        "id": "i1",
        "started_at": "2026-01-01T00:00:00",
        "ended_at": "2026-01-01T00:02:00",
        "fault_at": "2026-01-01T00:01:00",
        "system_info": {"os": "Windows 11"},
        "events": [
            {
                "time": "2026-01-01 00:00:55",
                "event_id": "7000",
                "level": "错误",
                "source": "Service Control Manager",
                "log": "System",
                "message": "服务 jwNetfilter 启动失败。",
            },
            {
                "time": "2026-01-01 00:00:56",
                "event_id": "1000",
                "level": "错误",
                "source": "Application Error",
                "log": "Application",
                "message": "DNS 域名解析超时 timeout",
            },
        ],
        "logs": [
            {
                "name": "app.log",
                "content": "2026-01-01 00:00:58 ERROR 数据库连接失败",
            }
        ],
        "notes": [],
    }


class InteractiveReportTests(unittest.TestCase):

    def _render(self, session=None):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.html"
            generate_html_report(session or _session(), out)
            return out.read_text(encoding="utf-8")

    def test_no_unreplaced_markers(self):
        html = self._render()
        leftovers = set(re.findall(r"__[A-Z_]+__", html))
        self.assertEqual(leftovers, set())

    def test_has_navigation(self):
        html = self._render()
        self.assertIn('class="bs-nav"', html)
        self.assertIn('href="#sec-analysis"', html)

    def test_all_sections_have_ids(self):
        html = self._render()
        for anchor in (
            "sec-task", "sec-system", "sec-timeline", "sec-summary",
            "sec-analysis", "sec-correlation", "sec-events",
            "sec-logs", "sec-notes", "sec-privacy",
        ):
            with self.subTest(anchor=anchor):
                self.assertIn('id="{}"'.format(anchor), html)

    def test_has_toolbar_and_filters(self):
        html = self._render()
        self.assertIn('id="bs-keyword"', html)
        self.assertIn('data-filter-level="错误"', html)
        self.assertIn("addEventListener", html)

    def test_has_backtop(self):
        html = self._render()
        self.assertIn('class="bs-backtop"', html)

    def test_rows_have_filter_attributes(self):
        html = self._render()
        self.assertIn('data-filter-group="events"', html)
        self.assertIn('data-filter-group="analysis"', html)
        self.assertIn('data-filter-group="timeline"', html)

    def test_no_external_resources(self):
        """报告必须单文件离线可用：不引用任何外部 URL。"""
        html = self._render()
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("<script src=", html)
        self.assertNotIn("@import", html)

    def test_correlation_graph_present(self):
        html = self._render()
        self.assertIn('class="bs-graph"', html)
        self.assertIn("线索关联图", html)

    def test_graph_handles_empty(self):
        result = build_correlation_graph([])
        self.assertIn("没有可绘制", result)


class InteractiveHelpersTests(unittest.TestCase):

    def test_build_nav(self):
        html = build_nav([("a", "章节 A")])
        self.assertIn('href="#a"', html)
        self.assertIn("章节 A", html)

    def test_build_toolbar(self):
        html = build_toolbar(["错误", "警告"])
        self.assertIn('data-filter-level="错误"', html)
        self.assertIn('data-filter-level="警告"', html)

    def test_build_graph_with_group(self):
        group = {
            "priority": "高",
            "relationship": "系统事件与程序日志在相近时间段内出现异常",
            "findings": [
                {"rule_id": "R001", "event_id": "7000"},
                {"rule_id": "R004", "event_id": "-"},
            ],
        }
        svg = build_correlation_graph([group])
        self.assertIn("<svg", svg)
        self.assertIn("circle", svg)
        self.assertIn("line", svg)
        self.assertIn("R001", svg)


if __name__ == "__main__":
    unittest.main()
