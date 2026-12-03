#!/usr/bin/env python3
"""s5tun.py — 中国移动游戏加速器隧道客户端（本地 SOCKS5 入口，TCP + UDP）

TCP（10800）协议（2026-12-01 抓包 + LD_PRELOAD 取证解出）：
  1. C->S  3B   fa fe 7d
  2. S->C  6B   05 82 <4B nonce>
  3. C->S  70B  XOR_FF( 01 | 13 | account(19) | 20 | HMAC_SHA256(key=account+secret, msg=nonce) | 16B params )
  4. S->C  2B   01 00 = 认证成功（01 ff = 拒绝）
  5. C->S  10B  XOR_FF(05 01 00 01 | IPv4 | port)     ← SOCKS5 CONNECT，但要 XOR
  6. S->C  10B  05 00 00 01 00000000 0000             ← 明文，表示成功
  7. 数据：上行 XOR_FF，下行明文

UDP（10801）协议：
  上行：XOR_FF( 00 00 00 01 | dstIPv4(4) | dstPort(2) | payload )
  下行：明文 ( 00 00 00 01 | srcIPv4(4) | srcPort(2) | payload )
  无需认证，仅按源 IP 放行；可用于任意目标 UDP（DNS/STUN/NTP/QUIC）。
"""
import argparse
import hashlib
import hmac
import select
import socket
import struct
import sys
import threading
import time

X = lambda b: bytes(c ^ 0xFF for c in b)
TAIL = bytes.fromhex("0f0101050302000a0402007105020004")


class Node:
    def __init__(self, acc, secret, host, port, timeout=10, udp_port=10801):
        self.acc = acc.encode()
        self.key = self.acc + secret.encode()
        self.host, self.port, self.timeout = host, port, timeout
        self.udp_port = udp_port

    def auth(self):
        s = socket.create_connection((self.host, self.port), self.timeout)
        s.settimeout(self.timeout)
        s.sendall(bytes.fromhex("fafe7d"))
        ch = s.recv(6)
        if len(ch) != 6 or ch[:2] != b"\x05\x82":
            raise IOError("bad challenge %s" % ch.hex())
        nonce = ch[2:6]
        body = (b"\x01" + bytes([len(self.acc)]) + self.acc + b"\x20"
                + hmac.new(self.key, nonce, hashlib.sha256).digest() + TAIL)
        s.sendall(X(body))
        ack = s.recv(2)
        if ack != b"\x01\x00":
            raise IOError("auth rejected %s" % ack.hex())
        return s

    def connect(self, ip, port):
        s = self.auth()
        s.sendall(X(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port)))
        rep = s.recv(10)
        if len(rep) < 2 or rep[:2] != b"\x05\x00":
            s.close()
            raise IOError("connect rejected %s" % rep.hex())
        return s


def pipe(src, dst, xor):
    try:
        while True:
            d = src.recv(16384)
            if not d:
                break
            dst.sendall(X(d) if xor else d)
    except Exception:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass


def udp_associate(cli, node, verbose):
    """SOCKS5 UDP ASSOCIATE：把客户端 UDP 报文经 10801 隧道转发。"""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    u.setblocking(False)
    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.setblocking(False)
    bip, bport = u.getsockname()
    cli.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(bip) + struct.pack(">H", bport))
    if verbose:
        print("  [+] UDP associate -> %s:%d (relay %s:%d)"
              % (node.host, node.udp_port, bip, bport), flush=True)
    client = None
    last = time.time()
    try:
        while True:
            r, _, _ = select.select([u, up, cli], [], [], 30)
            if not r:
                if time.time() - last > 300:      # 5 分钟无流量回收
                    break
                continue
            if cli in r:
                d = cli.recv(256)
                if not d:                          # 控制连接关闭 -> 结束关联
                    break
            if u in r:
                pkt, addr = u.recvfrom(65535)
                client = addr
                last = time.time()
                if len(pkt) < 11 or pkt[3] != 1:   # 仅支持 IPv4 目标
                    continue
                frag = pkt[2]
                if frag not in (0,):
                    continue
                dst, dport = pkt[4:8], struct.unpack(">H", pkt[8:10])[0]
                body = b"\x00\x00\x00\x01" + dst + struct.pack(">H", dport) + pkt[10:]
                try:
                    up.sendto(X(body), (node.host, node.udp_port))
                except Exception:
                    pass
            if up in r:
                d, _ = up.recvfrom(65535)
                last = time.time()
                if len(d) < 10 or client is None:
                    continue
                out = b"\x00\x00\x00\x01" + d[4:10] + d[10:]
                try:
                    u.sendto(out, client)
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        for s in (u, up, cli):
            try:
                s.close()
            except Exception:
                pass
        if verbose:
            print("  [-] UDP associate closed", flush=True)


def handle(cli, node, verbose):
    try:
        cli.settimeout(30)
        head = cli.recv(2)
        if len(head) < 2 or head[0] != 5:
            cli.close(); return
        nm = head[1]
        cli.recv(nm)
        cli.sendall(b"\x05\x00")
        req = cli.recv(4)
        if len(req) < 4:
            cli.close(); return
        cmd = req[1]
        atyp = req[3]
        if atyp == 1:
            ip = socket.inet_ntoa(cli.recv(4))
        elif atyp == 3:
            ln = cli.recv(1)[0]
            ip = socket.gethostbyname(cli.recv(ln).decode())
        else:
            cli.close(); return
        port = struct.unpack(">H", cli.recv(2))[0]

        if cmd == 3:                                # UDP ASSOCIATE
            cli.settimeout(None)
            udp_associate(cli, node, verbose)
            return

        try:
            up = node.connect(ip, port)
        except Exception as e:
            if verbose:
                print("  [!] %s:%d %s" % (ip, port, e), flush=True)
            cli.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            cli.close(); return
        if verbose:
            print("  [+] %s:%d" % (ip, port), flush=True)
        cli.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        t = threading.Thread(target=pipe, args=(up, cli, False), daemon=True)
        t.start()
        pipe(cli, up, True)
    except Exception:
        try:
            cli.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:1080")
    ap.add_argument("--node", required=True, help="节点 ip:10800，由 getServerList 取得")
    ap.add_argument("--udp-port", type=int, default=10801)
    ap.add_argument("--account", required=True, help="19 位 socks5Account")
    ap.add_argument("--secret", required=True, help="socks5Password（8 字符）")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()

    host, port = a.listen.split(":")
    nh, np = a.node.split(":")
    node = Node(a.account, a.secret, nh, int(np), udp_port=a.udp_port)

    s = node.auth(); s.close()
    print("auth ok -> %s:%s (udp %s:%d)" % (nh, np, nh, a.udp_port), flush=True)

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(128)
    print("socks5 on %s:%s" % (host, port), flush=True)
    while True:
        c, addr = srv.accept()
        threading.Thread(target=handle, args=(c, node, not a.quiet), daemon=True).start()


if __name__ == "__main__":
    main()