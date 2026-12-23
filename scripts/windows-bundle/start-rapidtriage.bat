@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
chcp 65001 >nul
title RapidTriage
set "BUNDLE_PYTHON=%~dp0app\python\python.exe"
if not exist "%BUNDLE_PYTHON%" (
  echo [오류] 프로그램 파일을 찾을 수 없습니다. ZIP 안에서 바로 실행했거나 압축이 덜 풀렸습니다.
  echo [조치] ZIP 파일을 폴더에 모두 압축 해제한 뒤, 그 폴더에서 다시 실행하세요.
  if not defined RAPIDTRIAGE_NO_PAUSE pause
  exit /b 1
)
"%BUNDLE_PYTHON%" -B "%~dp0app\launcher.py" start %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" if not defined RAPIDTRIAGE_NO_PAUSE pause
exit /b %EXIT_CODE%
