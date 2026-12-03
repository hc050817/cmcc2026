#!/bin/sh
# ytlan_guard.sh —— 保命巡检 v2
#   手动: ytlan_guard.sh once   常驻: ytlan_guard.sh loop
#   v2 加固（2026-12-01 23:0x）：
#     1) 隧道判据从"SOCKS 问候"改为**真实 CONNECT 1.1.1.1:443**（问候由 frag 自己应答，测不出上游死活）
#     2) 连续 3 次失败才撤劫持（避免抖动）
#     3) 集合健康检查：ytw 元素 <4000 或 ytw.txt 丢失/过期 → 重灌
#     4) ytw_loop 续命进程不在 → 拉起
#     5) 日志超 2MB 自动清空（/tmp 是内存盘）
DIR=/data/ytproxy
LOG=/tmp/ytlan_guard.log
PROXY=127.0.0.1:1186
FAILF=/tmp/.ytguard_fail
MAXLOG=2097152
MINSET=4000

log() { echo "$(date '+%m-%d %H:%M:%S') $*" >>$LOG; }
hexport() { printf '%04X' "$1"; }
# 端口判据优先读 /proc/net（16 进制），避免 netstat 抖动导致的假阴性（2026-12-02 10:34 事故）
port_up() { ph=$(hexport "$1"); grep -qi ":$ph " /proc/net/tcp /proc/net/tcp6 2>/dev/null || netstat -tln 2>/dev/null | grep -q ":$1 "; }
udp_up() { ph=$(hexport "$1"); grep -qi ":$ph " /proc/net/udp 2>/dev/null || netstat -uln 2>/dev/null | grep -q ":$1 "; }

rotate() {
    for f in /tmp/ytdoh.log /tmp/redir2socks.log "$LOG"; do
        [ -f "$f" ] || continue
        sz=$(stat -c %s "$f" 2>/dev/null || echo 0)
        if [ "${sz:-0}" -gt "$MAXLOG" ]; then
            : > "$f"
            [ "$f" = "$LOG" ] || log "rotated $f (was ${sz}B)"
        fi
    done
}

start_ytdoh() {
    ( trap '' HUP; setsid python3 $DIR/ytdoh.py --listen 127.0.0.1:5399 --proxy $PROXY -v >>/tmp/ytdoh.log 2>&1 & )
    sleep 1
    if udp_up 5399; then log "started ytdoh"; else log "ytdoh start FAILED (port still down)"; fi
}
start_redir() {
    ( trap '' HUP; setsid python3 $DIR/redir2socks.py --listen 0.0.0.0:1188 --proxy $PROXY --max-conn 256 -v >>/tmp/redir2socks.log 2>&1 & )
    log "started redir2socks"
}
start_loop() {
    ( trap '' HUP; setsid sh $DIR/ytw_loop.sh >>/tmp/ytw_loop.log 2>&1 & )
    log "started ytw_loop"
}

# 真隧道探测：经 1186 做 CONNECT 1.1.1.1:443，回 05 00 00 01 才算通
tunnel_ok() {
    python3 -c '
import socket, sys
try:
    s = socket.create_connection(("127.0.0.1", 1186), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        sys.exit(1)
    s.sendall(b"\x05\x01\x00\x01" + bytes([1, 1, 1, 1]) + b"\x01\xbb")
    r = s.recv(4)
    s.close()
    sys.exit(0 if len(r) == 4 and r[1] == 0 else 1)
except Exception:
    sys.exit(1)
' 2>/dev/null
}

set_count() {
    nft list set ip ytlan ytw 2>/dev/null | grep -o '[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}' | wc -l
}

once() {
    rotate

    # 1) DNS 分支（两次判定，避免 netstat/瞬时抖动误报）
    if ! udp_up 5399; then
        sleep 1
        if ! udp_up 5399; then
            log "ytdoh down -> restart"
            start_ytdoh
        fi
    fi

    # 2) 透明转换器 + 劫持表
    if nft list table ip ytlan >/dev/null 2>&1; then
        if ! port_up 1188; then
            log "redir2socks down (ytlan ON) -> restart"
            start_redir
            sleep 2
            if ! port_up 1188; then
                log "restart failed -> ytlan off (fail-open)"
                sh $DIR/ytlan.sh off >>$LOG 2>&1
                return
            fi
        fi

        # 2a) 集合健康：元素太少或清单过期就重灌
        n=$(set_count)
        if [ "${n:-0}" -lt "$MINSET" ]; then
            log "set ytw low ($n < $MINSET) -> reapply"
            if [ -s $DIR/ytw.txt ]; then
                sh $DIR/ytw_apply.sh >>$LOG 2>&1
                log "reapply done, now $(set_count)"
            else
                log "ytw.txt missing -> start ytw_loop"
                start_loop
            fi
        fi

        # 2b) 续命进程在不在
        if [ "$(ps w | grep -c '[y]tw_loop.sh')" -eq 0 ]; then
            log "ytw_loop missing -> start"
            start_loop
        fi

        # 2c) 真隧道探测，3 振出局
        if tunnel_ok; then
            [ -f $FAILF ] && { rm -f $FAILF; log "tunnel recovered"; }
        else
            c=$(cat $FAILF 2>/dev/null || echo 0)
            c=$((c + 1))
            echo $c >$FAILF
            log "tunnel probe FAIL ($c/3)"
            if [ "$c" -ge 3 ]; then
                log "tunnel dead x3 -> ytlan off (fail-open)"
                sh $DIR/ytlan.sh off >>$LOG 2>&1
                rm -f $FAILF
            fi
        fi
    fi
}

loop() {
    log "guard start v2 (pid $$)"
    while true; do
        once
        sleep 20
    done
}

case "$1" in
    once) once ;;
    loop) loop ;;
    *) echo "usage: $0 once|loop"; exit 1 ;;
esac