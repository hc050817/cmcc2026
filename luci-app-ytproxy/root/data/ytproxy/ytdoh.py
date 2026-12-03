#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ytdoh.py —— 给 dnsmasq 用的「干净 DNS」分支

UDP 收 DNS 查询 ──▶ DoH(RFC8484, application/dns-message) ──▶ socks5h 127.0.0.1:1186
                                                              └─▶ 1.1.1.1 / dns.google
特点：
  * 只处理 A：AAAA 直接回 NODATA（强制 IPv4，避免设备优先走 IPv6 绕过代理）
  * 带 TTL 缓存（默认 60s，取应答里最小 TTL）
  * 上游全丢时回 SERVFAIL 而不是挂住（客户端会自动回落其它解析器）
  * 单条查询 8s 超时，最多 64 并发

用法：python3 ytdoh.py --listen 127.0.0.1:5399 --proxy 127.0.0.1:1186
"""
import argparse
import socket
import ssl
import struct
import sys
import threading
import time

UPSTREAMS = [("1.1.1.1", 443, "cloudflare-dns.com"), ("8.8.8.8", 443, "dns.google")]

_lock = threading.Lock()
_cache = {}          # key=(name,qtype) -> (expire, wire_response)
_inflight = [0]
MAX_INFLIGHT = 64


# ---------------- SOCKS5 客户端（走本地 frag 代理） ----------------
def socks_connect(proxy, host, port, timeout=10):
    ph, pp = proxy.rsplit(":", 1)
    s = socket.create_connection((ph, int(pp)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("socks greeting failed")
    ip = socket.inet_aton(host)
    s.sendall(b"\x05\x01\x00\x01" + ip + struct.pack(">H", port))
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        s.close()
        raise OSError("socks connect failed: %r" % (rep,))
    atyp = rep[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 4:
        s.recv(16 + 2)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    return s


# ---------------- DoH over SOCKS ----------------
def doh_query(wire, proxy, timeout=8):
    last = None
    for host, port, sni in UPSTREAMS:
        try:
            raw = socks_connect(proxy, host, port, timeout=timeout)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname=sni)
            s.settimeout(timeout)
            req = (
                "POST /dns-query HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Content-Type: application/dns-message\r\n"
                "Accept: application/dns-message\r\n"
                "Content-Length: %d\r\n"
                "Connection: close\r\n\r\n" % (host, len(wire))
            ).encode() + wire
            s.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                c = s.recv(4096)
                if not c:
                    break
                buf += c
            if b"\r\n\r\n" not in buf:
                raise OSError("no header")
            head, _, rest = buf.partition(b"\r\n\r\n")
            if b" 200 " not in head.split(b"\r\n")[0]:
                raise OSError("http status: %s" % head.split(b"\r\n")[0])
            clen = None
            for line in head.split(b"\r\n")[1:]:
                k, _, v = line.partition(b":")
                if k.strip().lower() == b"content-length":
                    clen = int(v.strip())
            if clen is None:
                raise OSError("no content-length")
            body = rest
            while len(body) < clen:
                c = s.recv(4096)
                if not c:
                    break
                body += c
            s.close()
            if len(body) < clen:
                raise OSError("short body")
            return body[:clen]
        except Exception as e:  # noqa
            last = e
            continue
    raise OSError("all upstreams failed: %s" % last)


# ---------------- DNS 报文工具 ----------------
def parse_q(wire):
    """返回 (name, qtype, question_end_offset)"""
    i = 12
    labels = []
    while i < len(wire) and wire[i]:
        ln = wire[i]
        labels.append(wire[i + 1:i + 1 + ln].decode("ascii", "ignore"))
        i += 1 + ln
    i += 1
    qtype = struct.unpack(">H", wire[i:i + 2])[0] if i + 2 <= len(wire) else 1
    return ".".join(labels), qtype, i + 4


def nodata(wire):
    """把应答改成 NOERROR + 0 答案（用于 AAAA）"""
    tid = wire[:2]
    qend = parse_q(wire)[2]
    return tid + b"\x81\x80" + struct.pack(">HHHH", 1, 0, 0, 0) + wire[12:qend]


def servfail(wire):
    tid = wire[:2]
    qend = parse_q(wire)[2]
    return tid + b"\x81\x82" + struct.pack(">HHHH", 1, 0, 0, 0) + wire[12:qend]


def min_ttl(resp):
    try:
        qend = parse_q(resp)[2]
        an = struct.unpack(">H", resp[6:8])[0]
        i = qend
        ttls = []
        for _ in range(an):
            while i < len(resp) and resp[i]:
                if resp[i] & 0xC0 == 0xC0:
                    i += 2
                    break
                i += 1 + resp[i]
            else:
                i += 1
            if i + 10 > len(resp):
                break
            t, cl, ttl, dl = struct.unpack(">HHIH", resp[i:i + 10])
            i += 10 + dl
            if t == 1 or t == 28:
                ttls.append(ttl)
        return min(ttls) if ttls else 60
    except Exception:
        return 60


# ---------------- 主循环 ----------------
def serve(args, log):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    host, port = args.listen.rsplit(":", 1)
    srv.bind((host, int(port)))
    log("ytdoh listening on %s -> socks %s" % (args.listen, args.proxy))

    def work(wire, addr, srv=srv):
        try:
            name, qtype, _ = parse_q(wire)
            if qtype == 28:                      # AAAA → NODATA
                srv.sendto(nodata(wire), addr)
                return
            key = (name, qtype)
            now = time.time()
            with _lock:
                hit = _cache.get(key)
                if hit and hit[0] > now:
                    # 缓存命中也必须把事务 ID 换成当前查询的，否则客户端会丢弃应答
                    srv.sendto(wire[:2] + hit[1][2:], addr)
                    return
            with _lock:
                if _inflight[0] >= MAX_INFLIGHT:
                    srv.sendto(servfail(wire), addr)
                    return
                _inflight[0] += 1
            try:
                resp = doh_query(wire, args.proxy)
            finally:
                with _lock:
                    _inflight[0] -= 1
            ttl = max(args.min_ttl, min(args.max_ttl, min_ttl(resp)))
            with _lock:
                if len(_cache) > 4096:
                    _cache.clear()
                _cache[key] = (time.time() + ttl, resp)
            srv.sendto(resp, addr)
            if args.verbose:
                log("  %s type=%d ttl=%d len=%d" % (name, qtype, ttl, len(resp)))
        except Exception as e:  # noqa
            log("  [!] fail %s: %s" % (locals().get("name", "?"), e))
            try:
                srv.sendto(servfail(wire), addr)
            except Exception:
                pass

    while True:
        try:
            data, addr = srv.recvfrom(4096)
        except Exception:
            continue
        if len(data) < 12:
            continue
        threading.Thread(target=work, args=(data, addr), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:5399")
    ap.add_argument("--proxy", default="127.0.0.1:1186")
    ap.add_argument("--min-ttl", type=int, default=30)
    ap.add_argument("--max-ttl", type=int, default=600)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    def log(m):
        sys.stdout.write(time.strftime("%H:%M:%S ") + m + "\n")
        sys.stdout.flush()

    serve(a, log)


if __name__ == "__main__":
    main()