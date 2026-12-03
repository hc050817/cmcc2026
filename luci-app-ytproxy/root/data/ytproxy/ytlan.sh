#!/bin/sh
# ytlan.sh —— 只劫持 Google 段的透明代理开关（方案 A）
#   用法: ytlan.sh on | off | status | test <IP>
#   on   : 对 $LAN 的 Google 段 TCP 80/443 做 redirect 到 :1188；UDP 443 直接 reject（促 QUIC 回落）
#   test : 只对本机 → <IP> 的 443 做 redirect，用来验证转换器而不影响任何设备
#   off  : 删表，立即回直连
DIR=/data/ytproxy
LAN=${LAN:-192.168.100.0/24}
REDIR_PORT=${REDIR_PORT:-1188}
TBL=ytlan

off() {
    nft delete table ip $TBL 2>/dev/null && echo "ytlan: off (table deleted)" || echo "ytlan: already off"
}

status() {
    if nft list table ip $TBL >/dev/null 2>&1; then
        echo "ytlan: ON"
        nft -a list table ip $TBL | sed -n '1,40p'
    else
        echo "ytlan: OFF"
    fi
    echo "-- ports --"
    netstat -tln | grep -E ":($REDIR_PORT|1186) " || echo "  (1186/$REDIR_PORT not listening)"
    netstat -uln | grep ":5399 " || echo "  (5399 not listening)"
}

on() {
    off >/dev/null 2>&1
    nft -f $DIR/ytg.nft || { echo "ytlan: load set failed"; return 1; }
    nft add chain ip $TBL pre '{ type nat hook prerouting priority dstnat; policy accept; }'
    nft add rule ip $TBL pre ip saddr != $LAN return
    nft add rule ip $TBL pre ip daddr @ytg udp dport 443 counter reject
    nft add rule ip $TBL pre ip daddr @ytg tcp dport '{ 80, 443 }' counter redirect to :$REDIR_PORT
    # 动态集合 ytw（域名解析结果，带超时自动过期）
    nft add set ip $TBL ytw '{ type ipv4_addr; flags interval, timeout; auto-merge; timeout 24h; }' 2>/dev/null
    nft add rule ip $TBL pre ip daddr @ytw udp dport 443 counter reject
    nft add rule ip $TBL pre ip daddr @ytw tcp dport '{ 80, 443 }' counter redirect to :$REDIR_PORT
    if [ -s $DIR/ytw.txt ]; then
        sh $DIR/ytw_apply.sh >/dev/null 2>&1 && echo "ytlan: ytw 已装载 $(wc -l < $DIR/ytw.txt) 个 IP"
    else
        echo "ytlan: ytw 为空（先跑 gen_set.py 生成）"
    fi
    echo "ytlan: on (LAN=$LAN -> :$REDIR_PORT, udp/443 rejected)"
}

test_one() {
    ip=$1
    [ -z "$ip" ] && { echo "usage: ytlan.sh test <IP>"; return 1; }
    nft delete table ip $TBL 2>/dev/null
    nft -f $DIR/ytg.nft || { echo "ytlan: load set failed"; return 1; }
    nft add chain ip $TBL out '{ type nat hook output priority -100; policy accept; }'
    nft add rule ip $TBL out ip daddr $ip tcp dport 443 counter redirect to :$REDIR_PORT
    echo "ytlan: test mode (only 127.0.0.1 -> $ip:443 -> :$REDIR_PORT)"
}

case "$1" in
    on) on ;;
    off) off ;;
    status) status ;;
    test) test_one "$2" ;;
    *) echo "usage: $0 on|off|status|test <IP>"; exit 1 ;;
esac