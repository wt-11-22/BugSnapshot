@echo off
chcp 65001 >nul
title BugSnapshot - 故障现场采集与诊断助手
cd /d "%~dp0"

echo ============================================================
echo   BugSnapshot v0.3 - Windows 故障采集与诊断助手
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未找到 Python，请先安装 Python 3.8 或更高版本，
    echo        并在安装时勾选 "Add Python to PATH"。
    echo.
    pause
    exit /b 1
)

python -c "import tkinter" >nul 2>nul
if errorlevel 1 (
    echo [错误] 当前 Python 缺少 tkinter 模块，无法启动图形界面。
    echo        请重新安装 Python 并勾选 "tcl/tk and IDLE" 组件。
    echo.
    pause
    exit /b 1
)

echo 正在启动 BugSnapshot...
echo 使用提示：先"开始采集"，标记故障时间，可导入日志，
echo           最后"结束采集并生成报告"。
echo.

python main.py
if errorlevel 1 (
    echo.
    echo [提示] 程序异常退出。完整错误信息已写入 data\crash_log.txt
    echo.
    pause
)
