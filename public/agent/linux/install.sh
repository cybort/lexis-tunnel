#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
DEST="${HOME}/.config/lexis"
APP="$DEST/public/agent"
mkdir -p "$APP/windows" "$APP/android" "$APP/linux" "$DEST/scripts"
# Download archive keeps this script beside the agent. A checkout keeps it in public/agent/linux.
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
if [ -f "$HERE/lexis-sockopt.node" ]; then
  cp "$HERE/lexis-sockopt.node" "$APP/linux/"
elif [ -f "$SRC/linux/lexis-sockopt.node" ]; then
  cp "$SRC/linux/lexis-sockopt.node" "$APP/linux/"
fi
if [ -f "$HERE/sockopt.c" ]; then
  cp "$HERE/sockopt.c" "$APP/linux/"
elif [ -f "$SRC/linux/sockopt.c" ]; then
  cp "$SRC/linux/sockopt.c" "$APP/linux/"
fi
if [ -d "$SRC/windows" ]; then
  cp "$SRC/windows/"*.mjs "$APP/windows/"
fi
if [ -f "$SRC/android/lexis-android-capture.mjs" ]; then
  cp "$SRC/android/lexis-android-capture.mjs" "$APP/android/"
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
chmod +x "$APP/lexis-agent.mjs"
for name in lexis.config.json lexis.seal.json lexis.passphrase lexis-tls.key; do
  if [ -f "$APP/$name" ]; then
    chmod 600 "$APP/$name"
  fi
done
if ! command -v node >/dev/null 2>&1; then
  echo "需要 Node.js 22"
  exit 1
fi
NODE=$(command -v node)
if command -v systemctl >/dev/null 2>&1; then
  mkdir -p "${HOME}/.config/systemd/user"
  sed -e "s#@NODE@#${NODE}#" -e "s#@HOME@#${HOME}#" "$HERE/lexis-agent.service" > "${HOME}/.config/systemd/user/lexis-agent.service"
  systemctl --user daemon-reload
  systemctl --user enable --now lexis-agent.service
  echo "词隙已交给 systemd 用户服务，断线会自己拉起。"
else
  nohup "$NODE" "$APP/lexis-agent.mjs" >>"$DEST/agent.log" 2>&1 &
  echo $! > "$DEST/lexis-agent.pid"
  echo "没有 systemd，已在后台启动。PID $(cat "$DEST/lexis-agent.pid")"
fi
echo "状态页 http://127.0.0.1:17890/"
