@echo off
chcp 936 >nul 2>nul
setlocal
cd /d "%~dp0"
title NetSentinel

rem ============================================================
rem  NetSentinel 一键启动
rem  双击本文件即可：缺依赖自动安装 -> 静默后台启动（带守护，崩溃自动重启）
rem  -> 打开监测页面。
rem  完全不想弹浏览器时，请改用 NetSentinel.vbs。
rem ============================================================

set "PYC="
where python.exe >nul 2>nul
if not errorlevel 1 set "PYC=python.exe"
if not defined PYC if exist "%~dp0python.exe" set "PYC=%~dp0python.exe"

if not defined PYC (
  echo.
  echo   没有找到 Python，无法启动。
  echo.
  echo   Windows 7 最高只能装 Python 3.8.10，安装时务必勾选
  echo   "Add Python 3.8 to PATH"。
  echo.
  echo   下载地址: https://www.python.org/downloads/release/python-3810/
  echo.
  pause
  exit /b 1
)

"%PYC%" -c "import flask" >nul 2>nul
if errorlevel 1 (
  echo   首次运行，正在安装依赖 Flask（只需一次，需要能访问内网 pip 源）...
  "%PYC%" -m pip install --disable-pip-version-check -q -r "%~dp0requirements.txt"
  if errorlevel 1 (
    echo.
    echo   依赖安装失败。若本机不能上网，请在能上网的机器上执行
    echo       pip download flask -d wheels
    echo   把 wheels 目录拷到本目录后执行
    echo       python -m pip install --no-index --find-links wheels flask
    echo.
    pause
    exit /b 1
  )
)

rem 已经有实例在跑时，下面的启动会被互斥量挡掉，不会起第二个
start "" wscript.exe //nologo "%~dp0NetSentinel.vbs"

rem 等它写出真实监听地址（端口被占用时会顺延，所以不能写死 8000）
set /a NS_WAIT=0
:ns_wait
if exist "%~dp0data\runtime.json" goto ns_open
set /a NS_WAIT+=1
if %NS_WAIT% geq 24 goto ns_done
ping -n 1 -w 250 127.0.0.1 >nul
goto ns_wait

:ns_open
"%PYC%" -c "import json,io;open(r'%~dp0data\_url.tmp','w').write(json.load(io.open(r'%~dp0data\runtime.json',encoding='utf-8'))['url'])" 2>nul
if not exist "%~dp0data\_url.tmp" goto ns_done
set /p NS_URL=<"%~dp0data\_url.tmp"
del "%~dp0data\_url.tmp" >nul 2>nul
if defined NS_URL start "" "%NS_URL%"

:ns_done
rem 窗口立即关闭：程序已经在通知区域后台运行
exit /b 0
