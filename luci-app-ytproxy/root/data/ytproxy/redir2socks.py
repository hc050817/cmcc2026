#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
redir2socks.py —— 把 nft `redirect` 劫持来的 TCP 连接转给本地 SOCKS5（frag 分片代理）

链路：LAN 设备 → nft(y ytlan) redirect → 127.0.0.1:1188 → SOCKS5 127.0.0.1:1186 → 隧道 → Japan

用法：
  python3 redir2socks.py --listen 127.0.0.1:1188 --proxy 127.0.0.1:1186
说明：
  * 原始目的地靠 SO_ORIGINAL_DST 取（iptables/nft REDIRECT 场景）
  * 只支持 IPv4 目标；取不到原始目的地就断开（不会乱连）
  * 支持半关闭（客户端 FIN 后仍能把剩余响应读完）
"""
import argparse
import socket
import struct
import sys
import threading
import time

SO_ORIGINAL_DST = 80

_conns = [0]
_lock = threading.Lock()


def get_orig_dst(sock):
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port = struct.unpack(">H", raw[2:4])[0]
        ip = socket.inet_ntoa(raw[4:8])
        return ip, port
    except Exception:
        return None


def socks_dial(proxy, ip, port, timeout=10):
    ph, pp = proxy.rsplit(":", 1)
    s = socket.create_connection((ph, int(pp)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("socks greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port))
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        s.close()
        raise OSError("socks connect failed: %r" % (rep,))
    atyp = rep[3]
    if atyp == 1:
        s.recv(6)
    elif atyp == 4:
        s.recv(18)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln + 2)
    return s


def pump(src, dst, tag, log, verbose):
    n = 0
    try:
        while True:
            d = src.recv(65536)
            if not d:
                break
            n += len(d)
            dst.sendall(d)
    except Exception:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
        if verbose:
            log("  [%s] closed bytes=%d" % (tag, n))


def handle(cli, args, log):
    with _lock:
        if _conns[0] >= args.max_conn:
            try:
                cli.close()
            except Exception:
                pass
            return
        _conns[0] += 1
    up = None
    try:
        cli.settimeout(300)
        dst = get_orig_dst(cli)
        if not dst:
            cli.close()
            return
        ip, port = dst
        if ip.startswith("127.") or ip.startswith("0."):
            cli.close()
            return
        up = socks_dial(args.proxy, ip, port)
        if args.verbose:
            log("  [+] %s:%d" % (ip, port))
        t = threading.Thread(target=pump, args=(up, cli, "down", log, args.verbose), daemon=True)
        t.start()
        pump(cli, up, "up", log, args.verbose)
    except Exception as e:  # noqa
        if args.verbose:
            log("  [!] %s" % e)
    finally:
        with _lock:
            _conns[0] -= 1
        for s in (up, cli):
            try:
                if s:
                    s.close()
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:1188")
    ap.add_argument("--proxy", default="127.0.0.1:1186")
    ap.add_argument("--max-conn", type=int, default=256)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    def log(m):
        sys.stdout.write(time.strftime("%H:%M:%S ") + m + "\n")
        sys.stdout.flush()

    host, port = a.listen.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(256)
    log("redir2socks listening on %s -> socks %s (max %d)" % (a.listen, a.proxy, a.max_conn))
    while True:
        try:
            c, _ = srv.accept()
        except Exception:
            continue
        threading.Thread(target=handle, args=(c, a, log), daemon=True).start()


if __name__ == "__main__":
    try:
        threading.stack_size(512 * 1024)   # 每线程栈 512KB（默认 8MB），256 连接内存上限约 128MB
    except Exception:
        pass
    main()