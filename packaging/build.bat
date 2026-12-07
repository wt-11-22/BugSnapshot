@echo off
chcp 65001 >nul
title BugSnapshot - 打包为 Windows 可执行程序
cd /d "%~dp0\.."

echo ============================================================
echo   BugSnapshot - 打包为 Windows exe
echo ============================================================
echo.

where pyinstaller >nul 2>nul
if errorlevel 1 (
    echo [提示] 未找到 PyInstaller，正在尝试安装...
    python -m pip install pyinstaller
    if errorlevel 1 (
        echo [错误] PyInstaller 安装失败，请检查网络或手动安装：
        echo        python -m pip install pyinstaller
        pause
        exit /b 1
    )
)

echo 正在打包，请稍候（首次打包可能需要几分钟）...
python -m PyInstaller packaging/BugSnapshot.spec --noconfirm
if errorlevel 1 (
    echo.
    echo [错误] 打包失败，请检查上面的输出。
) else (
    echo.
    echo [完成] 打包成功！
    echo   程序位置：dist\BugSnapshot\BugSnapshot.exe
    echo   将整个 dist\BugSnapshot 目录分发给用户即可。
    echo.
    echo 注意：首次运行时，程序会在 exe 同级目录的 data 子目录
    echo       创建数据库和报告，请确保该目录可写。
)
echo.
pause
