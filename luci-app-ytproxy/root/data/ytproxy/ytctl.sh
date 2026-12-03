#!/bin/sh
# ytctl.sh —— 加速隧道控制器（给 ytpanel 调用，也可手跑）
# 用法: ytctl.sh {start|stop|restart|rules_on|rules_off|status|check|selftest}
DIR=/data/ytproxy
CONF=$DIR/ytpanel.conf
LOG=$DIR/log
RUND=/var/run
S5PID=$RUND/yt-s5tun.pid
FRPID=$RUND/yt-frag.pid
RDPID=$RUND/yt-redir.pid
DNPID=$RUND/yt-ytdoh.pid
GDPID=$RUND/yt-guard.pid
WLPID=$RUND/yt-ytwloop.pid
PY=$(command -v python3)
PORT_S5=${PORT_S5:-1080}
PORT_FRAG=${PORT_FRAG:-1186}
PORT_REDIR=${PORT_REDIR:-1188}
PORT_DNS=${PORT_DNS:-5399}

mkdir -p "$LOG" "$RUND"

conf_load() {
    [ -f "$CONF" ] && . "$CONF"
    [ -n "$NODE_IP" ] || NODE_IP=""
    [ -n "$NODE_PORT" ] || NODE_PORT="10800"
    [ -n "$S5_ACCOUNT" ] || S5_ACCOUNT=""
    [ -n "$S5_SECRET" ] || S5_SECRET=""
    [ -n "$LAN_CIDR" ] || LAN_CIDR=""
}

psrun() { # $1=pattern —— 没有 pidfile 时按进程名兜底（手工起的也能认出来）
    ps w | grep -F "$1" | grep -v grep | grep -v ytctl | grep -q .
}

isrun() { # $1=pidfile $2=pattern
    [ -f "$1" ] || return 1
    p=$(cat "$1" 2>/dev/null)
    [ -n "$p" ] || return 1
    [ -d "/proc/$p" ] || return 1
    grep -q "$2" "/proc/$p/cmdline" 2>/dev/null || return 1
    return 0
}

spawn() { # $1=pidfile $2=logfile, rest=command
    pf=$1; lf=$2; shift 2
    ( trap '' HUP; exec "$@" >>"$lf" 2>&1 ) &
    echo $! > "$pf"
    sleep 1
}

stop_pid() {
    [ -f "$1" ] || return 0
    p=$(cat "$1" 2>/dev/null)
    if [ -n "$p" ] && [ -d "/proc/$p" ]; then kill -9 "$p" 2>/dev/null; fi
    rm -f "$1"
}

stop_by_name() {
    for p in $(ps w | grep -F "$1" | grep -v grep | grep -v ytctl | awk '{print $1}'); do
        kill -9 "$p" 2>/dev/null
    done
}

detect_lan() {
    if [ -n "$LAN_CIDR" ]; then return 0; fi
    LAN_CIDR=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet /{print $2; exit}')
    [ -n "$LAN_CIDR" ] || LAN_CIDR=$(ip -4 addr show br0 2>/dev/null | awk '/inet /{print $2; exit}')
    [ -n "$LAN_CIDR" ] || LAN_CIDR=$(ip -4 addr show br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\/[0-9]*\).*/\1/p' | head -1)
    [ -n "$LAN_CIDR" ] || LAN_CIDR="192.168.1.0/24"
}

creds_ok() {
    [ -n "$NODE_IP" ] && [ -n "$S5_ACCOUNT" ] && [ -n "$S5_SECRET" ]
}

start_s5() {
    { isrun "$S5PID" "s5tun.py" || psrun "s5tun.py"; } && { echo "s5tun 已在运行"; return 0; }
    creds_ok || { echo "ERR 凭据未配置"; return 1; }
    stop_by_name "s5tun.py"
    spawn "$S5PID" "$LOG/s5tun.log" "$PY" "$DIR/s5tun.py" \
        --listen "127.0.0.1:$PORT_S5" --node "$NODE_IP:$NODE_PORT" \
        --account "$S5_ACCOUNT" --secret "$S5_SECRET" -q
}

start_frag() {
    { isrun "$FRPID" "frag_proxy.py" || psrun "frag_proxy.py"; } && { echo "frag 已在运行"; return 0; }
    stop_by_name "frag_proxy.py"
    spawn "$FRPID" "$LOG/frag.log" "$PY" "$DIR/frag_proxy.py" \
        --listen "0.0.0.0:$PORT_FRAG" --upstream "127.0.0.1:$PORT_S5" \
        --split 120 --seg 1 --delay 5 --probe 600 --dns-port 5353 --max-conn 400
}

start_redir() {
    { isrun "$RDPID" "redir2socks.py" || psrun "redir2socks.py"; } && { echo "redir 已在运行"; return 0; }
    stop_by_name "redir2socks.py"
    spawn "$RDPID" "$LOG/redir.log" "$PY" "$DIR/redir2socks.py" \
        --listen "0.0.0.0:$PORT_REDIR" --proxy "127.0.0.1:$PORT_FRAG" --max-conn 512
}

start_dns() {
    { isrun "$DNPID" "ytdoh.py" || psrun "ytdoh.py"; } && { echo "ytdoh 已在运行"; return 0; }
    stop_by_name "ytdoh.py"
    spawn "$DNPID" "$LOG/ytdoh.log" "$PY" "$DIR/ytdoh.py" --listen "127.0.0.1:$PORT_DNS" \
        --proxy "127.0.0.1:$PORT_FRAG"
}

rules_on() {
    detect_lan
    LAN=$LAN_CIDR REDIR_PORT=$PORT_REDIR sh "$DIR/ytlan.sh" on
}

rules_off() {
    sh "$DIR/ytlan.sh" off 2>/dev/null
    nft delete table ip ytlan 2>/dev/null
    echo "rules off"
}

start_guard() {
    { isrun "$GDPID" "ytlan_guard.sh" || psrun "ytlan_guard.sh"; } && return 0
    spawn "$GDPID" "$LOG/guard.log" sh "$DIR/ytlan_guard.sh" loop
}

start_wloop() {
    { isrun "$WLPID" "ytw_loop.sh" || psrun "ytw_loop.sh"; } && return 0
    spawn "$WLPID" "$LOG/ytwloop.log" sh "$DIR/ytw_loop.sh"
}

handshake_ok() { # $1=port  发 SOCKS5 问候，首字节 05 视为活着
    "$PY" - "$1" <<'PY'
import socket,sys
p=int(sys.argv[1])
try:
    s=socket.create_connection(("127.0.0.1",p),5); s.sendall(b"\x05\x01\x00")
    d=s.recv(2); s.close(); sys.exit(0 if d and d[0]==5 else 1)
except Exception: sys.exit(1)
PY
}

tunnel_ok() { handshake_ok "$PORT_FRAG"; }

do_start() {
    conf_load; detect_lan
    start_s5 || return 1
    sleep 2
    if ! handshake_ok "$PORT_S5"; then
        echo "ERR 隧道握手失败（检查节点/账号/密码）"
        tail -n 20 "$LOG/s5tun.log" 2>/dev/null
        stop_pid "$S5PID"; stop_by_name "s5tun.py"; return 2
    fi
    start_frag; sleep 1; start_redir; start_dns; rules_on; start_guard; start_wloop
    sleep 1
    if handshake_ok "$PORT_FRAG"; then echo "OK 已启动（链路正常）"; else echo "OK 已启动（分片端口未应答，检查 frag.log）"; fi
}

do_stop() {
    stop_pid "$GDPID"; stop_pid "$WLPID"
    rules_off
    stop_pid "$RDPID"; stop_pid "$DNPID"; stop_pid "$FRPID"; stop_pid "$S5PID"
    sleep 1
    stop_by_name "ytlan_guard.sh"; stop_by_name "ytw_loop.sh"
    stop_by_name "redir2socks.py"; stop_by_name "ytdoh.py"
    stop_by_name "frag_proxy.py"; stop_by_name "s5tun.py"
    echo "OK 已停止"
}

do_status() {
    conf_load; detect_lan
    a=0; { isrun "$S5PID" "s5tun.py" || psrun "s5tun.py"; } && a=1; echo "S5=$a"
    b=0; { isrun "$FRPID" "frag_proxy.py" || psrun "frag_proxy.py"; } && b=1; echo "FRAG=$b"
    c=0; { isrun "$RDPID" "redir2socks.py" || psrun "redir2socks.py"; } && c=1; echo "REDIR=$c"
    d=0; { isrun "$DNPID" "ytdoh.py" || psrun "ytdoh.py"; } && d=1; echo "DNS=$d"
    e=0; { isrun "$GDPID" "ytlan_guard.sh" || psrun "ytlan_guard.sh"; } && e=1; echo "GUARD=$e"
    f=0; nft list table ip ytlan >/dev/null 2>&1 && f=1; echo "RULES=$f"
    g=0; tunnel_ok && g=1; echo "TUN=$g"
    echo "LAN=$LAN_CIDR"
    echo "NODE=$NODE_IP:$NODE_PORT"
    echo "ACCOUNT=$S5_ACCOUNT"
    cnt=$(netstat -tn 2>/dev/null | grep -c ":$NODE_PORT ")
    echo "CONN=$cnt"
    echo "YTW=$(nft list set ip ytlan ytw 2>/dev/null | grep -c '[0-9]/')"
}

case "$1" in
    start)     do_start ;;
    stop)      do_stop ;;
    restart)   do_stop; sleep 1; do_start ;;
    rules_on)  conf_load; rules_on ;;
    rules_off) rules_off ;;
    status)    do_status ;;
    check)     conf_load; echo "creds_ok=$(creds_ok && echo 1 || echo 0)"; echo "lan=$LAN_CIDR" ;;
    *) echo "usage: $0 {start|stop|restart|rules_on|rules_off|status|check}"; exit 1 ;;
esac