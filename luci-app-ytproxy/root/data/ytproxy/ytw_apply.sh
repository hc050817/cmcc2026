#!/bin/sh
# ytw_apply.sh —— 把 ytw.txt 里的 IP 灌进 nft 动态集合 ytw（分批，带超时刷新）
DIR=/data/ytproxy
TBL=ytlan
SET=ytw
FILE=$DIR/ytw.txt

nft list table ip $TBL >/dev/null 2>&1 || { echo "ytw_apply: ytlan 未开启，跳过"; exit 0; }
[ -s "$FILE" ] || { echo "ytw_apply: $FILE 为空"; exit 1; }

total=$(wc -l < $FILE)
awk -v n=400 '{buf = buf $0 ", "; if (NR % n == 0) {print buf; buf = ""}} END {if (buf != "") print buf}' "$FILE" |
while read -r chunk; do
    nft add element ip $TBL $SET "{ $chunk }" 2>/dev/null
done
cnt=$(nft list set ip $TBL $SET 2>/dev/null | grep -c "elements")
echo "ytw_apply: 源 $total 条，集合已装载（元素计数见 nft list set ip $TBL $SET）"