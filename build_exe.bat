@echo off
title Build Custom SADP EXE
cd /d "%~dp0"

echo [1/3] Checking build dependencies...
python -m pip install --upgrade pyinstaller pystray pillow
if errorlevel 1 (
  echo Failed to install dependencies.
  pause
  exit /b 1
)

echo [2/3] Generating multi-size app_icon.ico from favicon.png...
python -c "from PIL import Image; img=Image.open('favicon.png').convert('RGBA'); img.save('app_icon.ico', format='ICO', sizes=[(16,16),(32,32),(48,48),(64,64),(128,128),(256,256)])"
if errorlevel 1 (
  echo Failed to generate app_icon.ico.
  pause
  exit /b 1
)

echo [3/3] Packaging CustomSADP.exe with PyInstaller...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name "CustomSADP" ^
  --icon "app_icon.ico" ^
  --add-data "index.html;." ^
  --add-data "favicon.png;." ^
  tray_app.py

if errorlevel 1 (
  echo Build failed.
  pause
  exit /b 1
)

echo.
echo Done! Executable created at: dist\CustomSADP.exe
pause
