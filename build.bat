@echo off
echo Building Threat Monitor...
pyinstaller --noconfirm --onefile --windowed ^
  --name "ThreatMonitor" ^
  --icon "icon.ico" ^
  --add-data "templates;templates" ^
  --add-data "icon.ico;." ^
  --hidden-import "storage" ^
  --hidden-import "notifier" ^
  --hidden-import "sqlite3" ^
  --hidden-import "logging.handlers" ^
  --hidden-import "ipaddress" ^
  --hidden-import "flask" ^
  --hidden-import "flask_cors" ^
  --hidden-import "pystray" ^
  --hidden-import "plyer.platforms.win.notification" ^
  --hidden-import "scapy.all" ^
  --hidden-import "scapy.layers.dhcp" ^
  --hidden-import "scapy.layers.dns" ^
  --hidden-import "bleak" ^
  --hidden-import "nmap" ^
  --collect-submodules "bleak.backends.winrt" ^
  --noconsole ^
  --uac-admin ^
  app_launcher.py
echo.
echo Done! Your .exe is in the dist/ folder.
pause
