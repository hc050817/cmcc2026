#!/bin/sh
# 凭据自动续期（由 cron 每天调用；也可手动跑）
# 逻辑：读 ytpanel.conf 里的 UPDATED → 剩余不足 2 天就用已存 UNION_TOKEN 续期；
#       续期失败写 renew.need，LuCI 页面会红字提示需要短信登录。
# 开关：存在 /data/ytproxy/autorenew.on 才执行

DIR=/data/ytproxy
CONF=$DIR/ytpanel.conf
LOG=$DIR/log/autorenew.log
NEED=$DIR/renew.need

mkdir -p "$DIR/log"
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

[ -f "$DIR/autorenew.on" ] || { log "disabled (no autorenew.on)"; exit 0; }

[ -f "$CONF" ] || { log "no conf"; exit 1; }

UPDATED=$(sed -n 's/^UPDATED=//p' "$CONF" | head -n 1)
UNION_TOKEN=$(sed -n 's/^UNION_TOKEN=//p' "$CONF" | head -n 1)

[ -n "$UNION_TOKEN" ] || { echo "$(date) 配置里没有 UNION_TOKEN" > "$NEED"; log "no token"; exit 1; }

NOW=$(date +%s)
UPTS=$(date -d "$(echo "$UPDATED" | sed 's/T/ /')" +%s 2>/dev/null)
[ -n "$UPTS" ] || UPTS=0

if [ "$UPTS" -gt 0 ]; then
	LEFT=$(( (UPTS + 604800 - NOW) / 86400 ))
else
	LEFT=0
fi
log "check updated=${UPDATED:-none} left=${LEFT}d"

# 还剩 2 天以上，不折腾
if [ "$LEFT" -gt 2 ]; then
	exit 0
fi

OUT=$(python3 "$DIR/relogin.py" token "$UNION_TOKEN" --json 2>&1)
if echo "$OUT" | grep -q '"ok": true'; then
	log "renew OK: $OUT"
	rm -f "$NEED"
else
	echo "$(date '+%F %T') $OUT" > "$NEED"
	log "renew FAILED: $OUT"
	exit 1
fi

# 顺带保证隧道在跑（仅当设了开机自启时才拉起来，避免擅自改变用户意图）
if [ -f /etc/rc.d/S99ytproxy ] && ! pidof s5tun.py >/dev/null 2>&1; then
	log "tunnel down -> start"
	"$DIR/ytctl.sh" start >/dev/null 2>&1
fi

exit 0