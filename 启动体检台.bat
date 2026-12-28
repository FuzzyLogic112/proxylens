@echo off
chcp 65001 >nul
cd /d "%~dp0"

py -3 -c "import sys" >nul 2>nul
if %errorlevel%==0 (
    py -3 -m proxylens web
    goto :done
)

python -c "import sys" >nul 2>nul
if %errorlevel%==0 (
    python -m proxylens web
    goto :done
)

echo 未找到可用的 Python 3（py -3 或 python），请先安装 Python 3.10+ 并加入 PATH。
pause
exit /b 1

:done
if not %errorlevel%==0 (
    echo.
    echo ProxyLens 体检台启动或运行异常（退出码: %errorlevel%）。
    pause
    exit /b %errorlevel%
)
