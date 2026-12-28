@echo off
chcp 65001 >nul 2>nul
setlocal
cd /d "%~dp0"

py -3 -c "import sys" >nul 2>nul
if %errorlevel%==0 (
    py -3 -m proxylens.launcher
    goto :done
)

python -c "import sys" >nul 2>nul
if %errorlevel%==0 (
    python -m proxylens.launcher
    goto :done
)

echo [ProxyLens] 未检测到可用的 Python 3.10+ 运行环境。
echo 请先安装 Python 3.10 或更高版本，或从 GitHub Releases 下载免安装桌面版。
pause
exit /b 1

:done
if not %errorlevel%==0 (
    echo.
    echo [ProxyLens] 启动退出，退出码: %errorlevel%
    pause
)
endlocal
