"""交互式 HTML 报告的样式与脚本片段。

设计原则：
1. 全部使用浏览器原生 CSS / JavaScript，无任何外部依赖。
2. 报告仍是单个 HTML 文件，可离线打开、可随意分发。
3. 所有交互都是"增强"：即使 JavaScript 被禁用，静态报告依然完整可读。
4. 不联网、不写本地存储、不加载远程资源。
"""


# 注入到 <style> 末尾
INTERACTIVE_CSS = """
/* ===== 交互式增强 ===== */
.bs-toolbar {
    position: sticky;
    top: 0;
    z-index: 20;
    background: rgba(255,255,255,0.96);
    border: 1px solid #dde2e8;
    border-radius: 10px;
    padding: 10px 14px;
    margin: 16px 0 22px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
}
.bs-toolbar label {
    font-size: 13px;
    color: #4a5158;
}
.bs-toolbar input[type="text"] {
    flex: 1 1 220px;
    min-width: 180px;
    padding: 7px 10px;
    border: 1px solid #ccd3db;
    border-radius: 6px;
    font-size: 13px;
    font-family: inherit;
}
.bs-chip {
    border: 1px solid #ccd3db;
    background: #f7f9fb;
    border-radius: 999px;
    padding: 5px 12px;
    font-size: 12px;
    cursor: pointer;
    user-select: none;
}
.bs-chip:hover {
    background: #eef3f8;
}
.bs-chip.active {
    background: #2f6fb5;
    color: #fff;
    border-color: #2f6fb5;
}
.bs-nav {
    position: fixed;
    right: 18px;
    top: 50%;
    transform: translateY(-50%);
    z-index: 15;
    background: rgba(255,255,255,0.95);
    border: 1px solid #dde2e8;
    border-radius: 10px;
    padding: 10px 12px;
    font-size: 12px;
    max-height: 70vh;
    overflow: auto;
}
.bs-nav a {
    display: block;
    padding: 4px 6px;
    color: #36506b;
    text-decoration: none;
    white-space: nowrap;
}
.bs-nav a:hover {
    background: #eef3f8;
    border-radius: 5px;
}
.bs-toggle {
    cursor: pointer;
    color: #2f6fb5;
    font-size: 12px;
    border: 1px solid #ccd3db;
    border-radius: 5px;
    padding: 2px 8px;
    margin-left: 6px;
    white-space: nowrap;
}
.bs-hidden {
    display: none;
}
.bs-empty-note {
    padding: 12px;
    color: #8a4b08;
    background: #fff8e8;
}
.bs-graph {
    width: 100%;
    max-width: 900px;
    height: auto;
    border: 1px solid #e1e1e1;
    border-radius: 8px;
    background: #fbfcfe;
    margin: 8px 0 18px;
}
.bs-graph .edge { stroke: #9aa9b8; stroke-width: 1.5; }
.bs-graph .node { fill: #eaf2fb; stroke: #5b83ad; stroke-width: 1; }
.bs-graph .node-hot { fill: #fff0e8; stroke: #d07a3a; }
.bs-graph text { font-family: "Segoe UI", "Microsoft YaHei", sans-serif; font-size: 12px; fill: #223; }
.bs-graph .hot { fill: #b0401f; }
.bs-backtop {
    position: fixed;
    right: 18px;
    bottom: 22px;
    z-index: 15;
    border: 1px solid #ccd3db;
    background: #fff;
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 12px;
    cursor: pointer;
    color: #36506b;
}
.bs-backtop:hover { background: #eef3f8; }
.bs-filter-note { font-size: 12px; color: #6b7280; margin-left: 4px; }
@media (max-width: 900px) {
    .bs-nav { display: none; }
}
@media print {
    .bs-toolbar, .bs-nav, .bs-backtop, .bs-toggle { display: none !important; }
    .bs-collapsed { display: block !important; }
}
"""


# 注入到 </body> 之前
INTERACTIVE_JS = r"""
<script>
(function () {
    "use strict";

    function q(sel, root) { return (root || document).querySelector(sel); }
    function qa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

    // ---------- 长文本折叠 ----------
    qa("[data-collapsible]").forEach(function (cell) {
        var text = cell.textContent || "";
        if (text.length <= 260) { return; }
        cell.setAttribute("data-full", text);
        cell.classList.add("bs-collapsed");
        cell.textContent = text.slice(0, 260) + " … ";
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "bs-toggle";
        btn.textContent = "展开";
        btn.addEventListener("click", function () {
            if (cell.classList.contains("bs-collapsed")) {
                cell.textContent = cell.getAttribute("data-full");
                btn.textContent = "收起";
                cell.classList.remove("bs-collapsed");
            } else {
                cell.textContent = text.slice(0, 260) + " … ";
                btn.textContent = "展开";
                cell.classList.add("bs-collapsed");
            }
        });
        cell.appendChild(btn);
    });

    // ---------- 表格筛选 ----------
    var keyword = q("#bs-keyword");
    var levelChips = qa(".bs-chip[data-filter-level]");
    var activeLevels = {};

    function norm(s) { return (s || "").toLowerCase(); }

    function applyFilter() {
        var term = keyword ? norm(keyword.value.trim()) : "";
        var hasLevelFilter = Object.keys(activeLevels).some(function (k) { return activeLevels[k]; });

        qa("[data-filter-group]").forEach(function (table) {
            var group = table.getAttribute("data-filter-group");
            var visible = 0;
            qa("tr[data-row]", table).forEach(function (row) {
                var rowText = norm(row.textContent);
                var rowLevel = row.getAttribute("data-level") || "";
                var matchTerm = !term || rowText.indexOf(term) >= 0;
                var matchLevel = !hasLevelFilter || activeLevels[rowLevel];
                var show = matchTerm && matchLevel;
                row.classList.toggle("bs-hidden", !show);
                if (show) { visible++; }
            });
            var note = q("[data-filter-note='" + group + "']");
            if (note) {
                note.textContent = "显示 " + visible + " 条";
            }
            var emptyRow = q("[data-empty-for='" + group + "']", table);
            if (emptyRow) {
                emptyRow.classList.toggle("bs-hidden", visible !== 0);
            }
        });
    }

    if (keyword) { keyword.addEventListener("input", applyFilter); }
    levelChips.forEach(function (chip) {
        chip.addEventListener("click", function () {
            var level = chip.getAttribute("data-filter-level");
            activeLevels[level] = !activeLevels[level];
            chip.classList.toggle("active", !!activeLevels[level]);
            applyFilter();
        });
    });

    // ---------- 平滑滚动 ----------
    qa(".bs-nav a").forEach(function (link) {
        link.addEventListener("click", function (e) {
            var id = link.getAttribute("href");
            var target = id && id.charAt(0) === "#" ? q(id) : null;
            if (target) {
                e.preventDefault();
                target.scrollIntoView({ behavior: "smooth", block: "start" });
            }
        });
    });

    var backtop = q(".bs-backtop");
    if (backtop) {
        backtop.addEventListener("click", function () {
            window.scrollTo({ top: 0, behavior: "smooth" });
        });
    }
})();
</script>
"""


def build_nav(items):
    """生成章节导航 HTML。items: [(id, 标题), ...]"""
    links = "".join(
        '<a href="#{}">{}</a>'.format(anchor, title)
        for anchor, title in items
    )
    return (
        '<nav class="bs-nav" aria-label="报告目录">'
        '<strong>目录</strong>' + links + '</nav>'
    )


def build_toolbar(levels):
    """生成筛选工具栏。levels: 可筛选级别列表。"""
    chips = "".join(
        '<span class="bs-chip" data-filter-level="{}">{}</span>'.format(
            level, level
        )
        for level in levels
    )
    return (
        '<div class="bs-toolbar">'
        '<label for="bs-keyword">筛选</label>'
        '<input type="text" id="bs-keyword" '
        'placeholder="输入关键词过滤下方表格…">'
        '<span class="bs-filter-note">按级别：</span>'
        + chips +
        '<span class="bs-filter-note">（级别可多选）</span>'
        '</div>'
    )


def build_backtop():
    return '<button class="bs-backtop" type="button">回到顶部</button>'


def _esc(text):
    from html import escape
    return escape(str(text or ""))


def build_correlation_graph(correlations):
    """把关联分析结果画成 SVG 关系图。

    每个关联组是一簇节点（每条线索一个节点），线条表示组内关联。
    颜色区分来源类型；高关注级别的组用暖色节点突出。
    """
    from math import cos, pi, sin

    correlations = [c for c in (correlations or []) if isinstance(c, dict)]
    if not correlations:
        return (
            '<p class="bs-filter-note">'
            "没有可绘制的关联线索图。</p>"
        )

    width = 900
    group_height = 150
    node_r = 17
    center_x = width / 2.0
    height = len(correlations) * group_height + 20

    parts = [
        '<svg class="bs-graph" viewBox="0 0 {} {}" '
        'role="img" aria-label="异常线索关联图">'.format(width, height)
    ]

    for group_index, group in enumerate(correlations):
        findings = [
            f for f in group.get("findings", [])
            if isinstance(f, dict)
        ]
        count = len(findings)
        if count == 0:
            continue

        base_y = group_index * group_height + 60
        priority = group.get("priority", "低")
        hot = priority in ("高", "中")
        ring_x = min(150, 420.0 / max(count, 1))

        # 组标题
        parts.append(
            '<text x="16" y="{}" class="{}">'
            "关联组 {} · {} · {} 条线索</text>".format(
                base_y - 34,
                "hot" if hot else "",
                group_index + 1,
                _esc(group.get("relationship", "异常线索")),
                count,
            )
        )

        coords = []
        for i in range(count):
            angle = 2 * pi * i / count - pi / 2
            x = center_x + ring_x * cos(angle)
            y = base_y + ring_x * 0.55 * sin(angle)
            coords.append((x, y))

        # 连线：两两相连（关联组内任意两线索在窗口内相关联）
        for i in range(len(coords)):
            for j in range(i + 1, len(coords)):
                x1, y1 = coords[i]
                x2, y2 = coords[j]
                parts.append(
                    '<line class="edge" x1="{:.1f}" y1="{:.1f}" '
                    'x2="{:.1f}" y2="{:.1f}"/>'.format(x1, y1, x2, y2)
                )

        # 节点
        for i, (x, y) in enumerate(coords):
            if str(findings[i].get("event_id", "-")) != "-":
                source_type = "系统事件"
            else:
                source_type = "程序日志"
            node_class = "node-hot" if hot else "node"
            label = str(findings[i].get("rule_id", "?"))
            parts.append(
                '<circle class="{}" cx="{:.1f}" cy="{:.1f}" r="{}"/>'
                '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" '
                'dominant-baseline="central">{}</text>'.format(
                    node_class, x, y, node_r, x, y, _esc(label)
                )
            )
            parts.append(
                '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" '
                'class="bs-filter-note">{}</text>'.format(
                    x, y + node_r + 12, _esc(source_type)
                )
            )

    parts.append("</svg>")
    return "".join(parts)
