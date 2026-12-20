#!/bin/sh
# 卸载 XDR agent（Linux）。
# 本机还在主机隔离、网络封锁、执行拦截或留有隔离文件时拒绝卸载，防止静默撤除安全遏制措施。
# 确认放弃这些处置加 --force。只删除 agent 自身文件；同机旁路探针配置（sensor.env）不受影响。
set -u

FORCE=
case "${1:-}" in
  --force) FORCE=1 ;;
  '') ;;
  *) echo "用法：$0 [--force]" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "需要 root 权限，请用 sudo 执行" >&2; exit 1; }

DIR=/etc/xdr
BIN=/usr/local/bin/xdr-agent

if [ -z "$FORCE" ] && [ -x "$BIN" ] && ! "$BIN" uninstall-check; then
  echo "先在控制面解除上述处置再卸载；确认放弃这些处置，加 --force 重新执行" >&2
  exit 1
fi

echo "停止 xdr-agent"
systemctl disable --now xdr-agent >/dev/null 2>&1 || true
rm -f /etc/systemd/system/xdr-agent.service
rm -rf /etc/systemd/system/xdr-agent.service.d
systemctl daemon-reload
systemctl reset-failed xdr-agent >/dev/null 2>&1 || true

if [ -n "$FORCE" ] && command -v nft >/dev/null; then
  nft delete table inet xdr_isolation >/dev/null 2>&1 || true
  nft delete table inet xdr_block >/dev/null 2>&1 || true
fi

echo "删除 xdr-agent 文件"
rm -f "$BIN" "$BIN.prev" /usr/local/bin/xdr-tray /usr/local/bin/xdr-agent-uninstall
rm -f /etc/xdg/autostart/xdr-tray.desktop /etc/profile.d/xdr-agent.sh
rm -rf /var/lib/xdr/agent
rmdir /var/lib/xdr 2>/dev/null || true
if [ -f "$DIR/sensor.env" ]; then
  rm -f "$DIR"/agent.env "$DIR"/agent.env.new "$DIR"/agent.key.pending
  rm -f "$DIR"/isolation.nft "$DIR"/isolation.nft.tmp "$DIR"/netblock.nft "$DIR"/netblock.nft.tmp "$DIR"/exec-block.json* "$DIR"/lsm-policy.dsse.json* "$DIR"/lsm-policy.dsse.tmp*
  for d in "$DIR"/identity-*; do
    [ -f "$d/agent.crt" ] && rm -rf "$d"
  done
else
  rm -rf "$DIR"
fi

case "$0" in /run/xdr-agent-uninstall*) rm -f "$0" ;; esac
echo "完成：XDR agent 已卸载"
