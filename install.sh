#!/bin/sh
# آیکون برنامه را در منو و روی دسکتاپ می‌گذارد؛ فقط برای همین کاربر.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
apps="$HOME/.local/share/applications"; icons="$HOME/.local/share/icons/hicolor/scalable/apps"
mkdir -p "$apps" "$icons"
cp "$here/icon.svg" "$icons/ax3-panel.svg"
cat > "$apps/ax3-panel.desktop" <<D
[Desktop Entry]
Type=Application
Name=AX3 Panel
Name[fa]=پنل روتر خانه
Comment=MikroTik hAP ax3 settings
Exec="$here/target/release/ax3-panel"
Icon=$icons/ax3-panel.svg
Terminal=false
Categories=Network;
StartupWMClass=chrome-127.0.0.1__-Default
D
desk=$(xdg-user-dir DESKTOP)
if [ -d "$desk" ] && [ "$desk" != "$HOME" ]; then
  cp "$apps/ax3-panel.desktop" "$desk/"; chmod +x "$desk/ax3-panel.desktop"
  gio set "$desk/ax3-panel.desktop" metadata::trusted true || true
fi
