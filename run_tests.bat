@echo off
chcp 65001 >nul
title BugSnapshot - 运行自动化测试
cd /d "%~dp0"

echo ============================================================
echo   BugSnapshot - 自动化测试
echo ============================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未找到 Python，请先安装 Python 3.8 或更高版本。
    pause
    exit /b 1
)

python -m unittest discover -s tests -v
if errorlevel 1 (
    echo.
    echo [结果] 存在失败的测试，请检查上面的输出。
) else (
    echo.
    echo [结果] 所有测试通过。
)
echo.
pause
