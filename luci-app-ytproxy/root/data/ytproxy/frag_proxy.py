#!/usr/bin/env python3
"""frag_proxy.py - ClientHello 分片代理（方案 C）

1. TLS 端到端（真证书、免装 CA、不怕 pinning、HTTP/2 保留）
2. 只把首包前 N 字节切成小片发出，DPI 拼不出 SNI
3. 域名走 DoH(1.1.1.1 via tunnel)，逐 IP 重试（首包可安全重放）
4. SOCKS5 成功应答在解析请求后立即回，避免握手死锁
"""
import argparse
import json
import socket
import ssl
import struct
import threading
import time

BUF = 16384
REP_OK = bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
CRLF = chr(13) + chr(10)
_DNS_CACHE = {}


def socks_dial(up_host, up_port, ip, port, timeout=10):
    s = socket.create_connection((up_host, int(up_port)), timeout)
    s.settimeout(timeout)
    s.sendall(bytes([5, 1, 0]))
    if s.recv(2) != bytes([5, 0]):
        raise IOError("upstream socks hello failed")
    s.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(ip) + struct.pack(">H", port))
    rep = s.recv(10)
    if len(rep) < 2 or rep[:2] != bytes([5, 0]):
        raise IOError("upstream socks connect " + rep.hex())
    return s


_DNS_MAX = 2000


def doh_resolve(name, up_host, up_port, timeout=8):
    hit = _DNS_CACHE.get(name)
    if hit and hit[0] > time.time():
        return hit[1]
    raw = socks_dial(up_host, up_port, "1.1.1.1", 443, timeout)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ss = ctx.wrap_socket(raw, server_hostname="cloudflare-dns.com")
    ss.settimeout(timeout)
    req = "GET /dns-query?name=" + name + "&type=A HTTP/1.1" + CRLF
    req += "Host: cloudflare-dns.com" + CRLF
    req += "accept: application/dns-json" + CRLF
    req += "connection: close" + CRLF + CRLF
    ss.sendall(req.encode())
    buf = b""
    while True:
        d = ss.recv(4096)
        if not d:
            break
        buf += d
        if len(buf) > 65536:
            break
    ss.close()
    body = buf.split((CRLF + CRLF).encode(), 1)[1]
    js = json.loads(body)
    ips = [a["data"] for a in js.get("Answer", []) if a.get("type") == 1]
    if not ips:
        raise IOError("doh no A for " + name)
    if len(_DNS_CACHE) >= _DNS_MAX:
        for k in list(_DNS_CACHE.keys())[:200]:
            _DNS_CACHE.pop(k, None)
    _DNS_CACHE[name] = (time.time() + 120, ips)
    return ips


def send_frag(sock, data, split, seg, delay):
    i = 0
    while i < len(data) and i < split:
        n = min(seg, split - i, len(data) - i)
        sock.sendall(data[i:i + n])
        i += n
        if delay:
            time.sleep(delay / 1000.0)
    if i < len(data):
        sock.sendall(data[i:])


def pump(src, dst):
    try:
        while True:
            d = src.recv(BUF)
            if not d:
                break
            dst.sendall(d)
    except Exception:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass


_CONN = [0]
_CONN_LOCK = threading.Lock()


def handle(cli, args, log):
    up = None
    with _CONN_LOCK:
        if _CONN[0] >= args.max_conn:
            try:
                cli.close()
            except Exception:
                pass
            return
        _CONN[0] += 1
    try:
        cli.settimeout(60)
        # 协议嗅探：0x05 = SOCKS5，其余按 HTTP CONNECT 处理（供 WinINET/浏览器系统代理使用）
        b1 = cli.recv(1)
        if not b1:
            cli.close()
            return
        if b1 == b"\x05":
            nm = cli.recv(1)[0]
            cli.recv(nm)
            cli.sendall(bytes([5, 0]))
            req = cli.recv(4)
            if len(req) < 4:
                cli.close()
                return
            atyp = req[3]
            if atyp == 1:
                name = socket.inet_ntoa(cli.recv(4))
                ips = [name]
            elif atyp == 3:
                ln = cli.recv(1)[0]
                name = cli.recv(ln).decode()
                ips = doh_resolve(name, args.up_host, args.up_port)
            else:
                cli.close()
                return
            port = struct.unpack(">H", cli.recv(2))[0]
            cli.sendall(REP_OK)
        else:
            buf = b1
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                c = cli.recv(1)
                if not c:
                    break
                buf += c
            line = buf.split(b"\r\n")[0].decode("latin-1")
            parts = line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                try:
                    cli.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                except Exception:
                    pass
                cli.close()
                return
            hostport = parts[1]
            name, _, ps = hostport.rpartition(":")
            if not name:
                cli.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                cli.close()
                return
            port = int(ps)
            if name[0].isdigit():
                ips = [name]
            else:
                ips = doh_resolve(name, args.up_host, args.up_port)
            cli.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        first = cli.recv(BUF)
        if not first:
            cli.close()
            return

        for ip in ips[:6]:
            try:
                up = socks_dial(args.up_host, args.up_port, ip, port)
            except Exception as e:
                log("[!] dial " + ip + " " + str(e))
                continue
            send_frag(up, first, args.split, args.seg, args.delay)

            up.settimeout(args.probe / 1000.0)
            try:
                d = up.recv(1)
            except socket.timeout:
                d = b"?"
            except Exception:
                d = b""

            if d == b"":
                log("[-] " + ip + " rejected, next")
                try:
                    up.close()
                except Exception:
                    pass
                up = None
                continue

            if d != b"?":
                cli.sendall(d)
            up.settimeout(300)
            log("[+] %s:%d via %s split=%d" % (name, port, ip, args.split))
            threading.Thread(target=pump, args=(up, cli), daemon=True).start()
            pump(cli, up)
            return

        cli.close()
    except Exception as e:
        log("[!] " + str(e))
        try:
            cli.close()
        except Exception:
            pass
    finally:
        try:
            if up:
                up.close()
        except Exception:
            pass
        with _CONN_LOCK:
            _CONN[0] -= 1


def dns_name(data, off):
    labels = []
    while True:
        ln = data[off]
        off += 1
        if ln == 0:
            break
        labels.append(data[off:off + ln].decode("latin-1"))
        off += ln
    return ".".join(labels), off


def dns_reply(query, ips):
    tid = query[:2]
    name, off = dns_name(query, 12)
    qend = off + 4
    ans = b""
    if ips:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ips[0])
    hdr = tid + struct.pack(">HHHHH", 0x8180, 1, 1 if ips else 0, 0, 0)
    return hdr + query[12:qend] + ans, name


def dns_server(a, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", a.dns_port))
    log("[dns] udp :%d via DoH-in-tunnel" % a.dns_port)
    while True:
        try:
            data, addr = s.recvfrom(2048)
            try:
                name, _ = dns_name(data, 12)
                ips = doh_resolve(name, a.up_host, a.up_port)
                s.sendto(dns_reply(data, ips)[0], addr)
            except Exception:
                s.sendto(dns_reply(data, [])[0], addr)
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dns-port", type=int, default=0)
    ap.add_argument("--max-conn", type=int, default=400)
    ap.add_argument("--listen", default="127.0.0.1:1182")
    ap.add_argument("--upstream", default="127.0.0.1:1080")
    ap.add_argument("--split", type=int, default=16)
    ap.add_argument("--seg", type=int, default=1)
    ap.add_argument("--delay", type=int, default=20)
    ap.add_argument("--probe", type=int, default=600)
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()
    a.up_host, _, a.up_port = a.upstream.partition(":")

    def log(m):
        if not a.quiet:
            print(m, flush=True)

    lh, _, lp = a.listen.partition(":")
    if a.dns_port:
        threading.Thread(target=dns_server, args=(a, log), daemon=True).start()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, int(lp)))
    srv.listen(128)
    log("frag %s:%s -> %s split=%d seg=%d delay=%dms probe=%dms"
        % (lh, lp, a.upstream, a.split, a.seg, a.delay, a.probe))
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, a, log), daemon=True).start()


if __name__ == "__main__":
    main()
