# 参与贡献 BugSnapshot

Windows 平台 Python 故障诊断与自动修复工具（v0.3.2）。欢迎提 Issue 或 Pull Request，帮它更稳定、更好用。

## 开发环境

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v（或双击 run_tests.bat，共 86 项）
```

CI：Windows + Python 3.10 / 3.11 / 3.12，compileall + unittest。提交前请在本地跑通测试，并为新增行为补充用例。

## 适合贡献的方向

新增故障检测/修复规则、改进报告生成、增强 GUI 交互与 Windows 兼容性

## 注意事项

- 与系统操作、修复执行相关的改动请格外注意安全边界，避免误删用户文件
- 提交信息建议使用 `feat:` / `fix:` / `docs:` / `test:` / `chore:` 前缀
- 新建分支提 PR，不要直接推送到 `main`

## 报告问题

使用 Issue 模板提供复现步骤、期望行为与运行环境；如涉及日志或诊断信息，请先隐去个人隐私数据。
