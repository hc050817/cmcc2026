#!/bin/sh
# ytw_loop.sh —— 每 6 小时重新解析域名并刷新 nft 集合（集合元素 12h 过期，必须续命）
DIR=/data/ytproxy
INTERVAL=${1:-21600}

while true; do
    if nft list table ip ytlan >/dev/null 2>&1; then
        echo "$(date '+%m-%d %H:%M:%S') refresh start" >>/tmp/ytw_loop.log
        python3 $DIR/gen_set.py --list $DIR/domains.txt --out $DIR/ytw.txt --workers 24 >>/tmp/ytw_loop.log 2>&1
        sh $DIR/ytw_apply.sh >>/tmp/ytw_loop.log 2>&1
        echo "$(date '+%m-%d %H:%M:%S') refresh done: $(wc -l < $DIR/ytw.txt) ips" >>/tmp/ytw_loop.log
    fi
    sleep $INTERVAL
done