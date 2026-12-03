#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_set.py —— 把域名表解析成 nft 集合（走 ytdoh:5399，干净解析）
用法:
  gen_set.py --list /data/ytproxy/domains.txt --out /data/ytproxy/ytw.txt [--workers 24]
输出: 每行一个 IPv4（去重、排序）
"""
import argparse
import random
import socket
import struct
import sys
import threading
import queue
import time

DOHSRV = ("127.0.0.1", 5399)


def build_query(name, qid):
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        b = part.encode("idna") if part else b""
        q += bytes([len(b)]) + b
    q += b"\x00" + struct.pack("!HH", 1, 1)
    return q


def parse_answers(buf):
    if len(buf) < 12:
        return []
    _qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    if flags & 0x000F:
        return []
    pos = 12
    for _ in range(qd):
        while pos < len(buf) and buf[pos]:
            if buf[pos] & 0xC0 == 0xC0:
                pos += 2
                break
            pos += buf[pos] + 1
        else:
            pos += 1
        pos += 4
    out = []
    for _ in range(an):
        if pos >= len(buf):
            break
        if buf[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(buf) and buf[pos]:
                pos += buf[pos] + 1
            pos += 1
        if pos + 10 > len(buf):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", buf[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4:
            out.append(socket.inet_ntoa(buf[pos:pos + 4]))
        pos += rdlen
    return out


def resolve(name, timeout=8):
    qid = random.randint(0, 0xFFFF)
    q = build_query(name, qid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, DOHSRV)
        buf, _ = s.recvfrom(4096)
        return parse_answers(buf)
    except Exception:
        return []
    finally:
        s.close()


def worker(q, out, lock, done, total):
    while True:
        try:
            name = q.get_nowait()
        except queue.Empty:
            return
        ips = resolve(name)
        with lock:
            for ip in ips:
                out.add(ip)
            done[0] += 1
            if done[0] % 200 == 0:
                sys.stderr.write("  %d/%d resolved, %d ips\n" % (done[0], total, len(out)))
                sys.stderr.flush()
        q.task_done()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", default="/data/ytproxy/domains.txt")
    ap.add_argument("--out", default="/data/ytproxy/ytw.txt")
    ap.add_argument("--workers", type=int, default=24)
    args = ap.parse_args()

    names = []
    seen = set()
    with open(args.list, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip().lower()
            if not line or line.startswith("#"):
                continue
            if any(c in line for c in " \t/:"):
                continue
            if not line.replace(".", "").replace("-", "").isalnum():
                continue
            if line in seen:
                continue
            seen.add(line)
            names.append(line)

    total = len(names)
    sys.stderr.write("domains=%d workers=%d\n" % (total, args.workers))
    q = queue.Queue()
    for n in names:
        q.put(n)
    out = set()
    lock = threading.Lock()
    done = [0]
    t0 = time.time()
    ths = [threading.Thread(target=worker, args=(q, out, lock, done, total), daemon=True)
           for _ in range(args.workers)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    ips = sorted(out, key=lambda x: tuple(int(p) for p in x.split(".")))
    with open(args.out, "w", encoding="utf-8") as f:
        for ip in ips:
            f.write(ip + "\n")
    sys.stderr.write("done: %d domains -> %d ips in %.1fs -> %s\n"
                     % (total, len(ips), time.time() - t0, args.out))


if __name__ == "__main__":
    main()