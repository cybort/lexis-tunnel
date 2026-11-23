#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
DEST="${HOME}/.lexis"
APP="$DEST/public/agent"
mkdir -p "$APP/windows" "$APP/android" "$DEST/scripts"
if [ -f "$HERE/lexis-agent.mjs" ]; then
  SRC="$HERE"
  SCRIPT_SRC="$HERE/scripts"
else
  SRC="$HERE/.."
  SCRIPT_SRC="$HERE/../../../scripts"
fi
cp "$SRC/lexis-agent.mjs" "$SRC/lexis-frame.mjs" "$SRC/lexis-http.mjs" "$SRC/lexis-tun.mjs" \
  "$SRC/lexis-dns-local.mjs" "$SRC/lexis-udp-flow.mjs" "$SRC/lexis-dns6.mjs" \
  "$SRC/lexis-ip.mjs" "$SRC/lexis-ip6.mjs" "$SRC/lexis-attribution.mjs" \
  "$SRC/zstd.wasm" "$SRC/lexis.config.json" "$APP/"
if [ -d "$SRC/windows" ]; then
  cp "$SRC/windows/"*.mjs "$APP/windows/"
fi
if [ -f "$SRC/android/lexis-android-capture.mjs" ]; then
  cp "$SRC/android/lexis-android-capture.mjs" "$APP/android/"
fi
if [ -f "$HERE/LexisVpnService.kt" ]; then
  cp "$HERE/LexisVpnService.kt" "$APP/android/"
elif [ -f "$SRC/android/LexisVpnService.kt" ]; then
  cp "$SRC/android/LexisVpnService.kt" "$APP/android/"
fi
for name in lexis-status-auth.mjs lexis-readiness.mjs lexis-readiness-events.mjs lexis-readiness-static.mjs lexis-diag-synth.mjs; do
  cp "$SCRIPT_SRC/$name" "$DEST/scripts/"
done
if [ -f "$HERE/lexis-tls.crt" ] && [ -f "$HERE/lexis-tls.key" ]; then
  cp "$HERE/lexis-tls.crt" "$HERE/lexis-tls.key" "$APP/"
fi
for name in lexis.seal.json lexis.passphrase; do
  if [ -f "$HERE/$name" ]; then
    cp "$HERE/$name" "$APP/"
  fi
done
for name in lexis.config.json lexis.seal.json lexis.passphrase lexis-tls.key; do
  if [ -f "$APP/$name" ]; then
    chmod 600 "$APP/$name"
  fi
done
if ! command -v node >/dev/null 2>&1; then
  echo "在 Termux 里先安装 Node.js 22：pkg install nodejs"
  exit 1
fi
BOOT="${HOME}/.termux/boot"
mkdir -p "$BOOT"
cat > "$BOOT/lexis" << EOF
#!/data/data/com.termux/files/usr/bin/sh
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock
cd "${APP}" || exit 1
nohup node lexis-agent.mjs >> "${DEST}/agent.log" 2>&1 &
EOF
chmod +x "$BOOT/lexis" "$APP/lexis-agent.mjs"
if ! pgrep -f "lexis-agent.mjs" >/dev/null 2>&1; then
  nohup node "$APP/lexis-agent.mjs" >>"$DEST/agent.log" 2>&1 &
fi
echo "词隙已在后台运行。装上 Termux:Boot 后，开机会执行 ~/.termux/boot/lexis。"
echo "系统接管要读会话文件，需要带 VpnService 的系统组件。本脚本只负责常驻进程，不会弹出系统 VPN 同意。"
echo "状态页 http://127.0.0.1:17890/"
