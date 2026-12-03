#!/usr/bin/env python3
"""中国移动智能加速器 —— 凭据续期（免 PC 客户端）。

接口全部匿名（已实测：无 token、无 sign）：
    POST /portal/union/pc/getImgCode   {guid}                          -> image/png + Set-Cookie, pcCode
    POST /portal/union/pc/getSmsCode   {phone, imgCode, guid}          -> 100000
    POST /portal/union/pc/login        {phone, smsCode, guid, versionName} -> data.game.token
    POST /goc/auth/oauth/token         grant_type=znxl&client_id..&token=<UNIONPC>  -> access_token
    POST /goc/portal/api/sdk/socks5/getUserPass  Authorization: Bearer <access_token> -> socks5Account/socks5Password

用法：
    relogin.py captcha                          # 取图形验证码到 CAPTCHA_PNG
    relogin.py sms <phone> <imgcode>            # 发短信
    relogin.py login <phone> <smscode>          # 登录并写入配置 + 重启隧道
    relogin.py token <UNIONPC_TOKEN>            # 已有 token 时直接续期
    relogin.py whois                            # 打印当前配置（脱敏）
公共参数：--dir /data/ytproxy --conf ytpanel.conf --no-restart --json
"""
import argparse
import base64
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

BASE = "https://aifast.komect.com"
OAUTH = dict(grant_type="znxl", client_id="ywg-znxl-g0ybmolcskwucekx",
             client_secret="d0njq108m6gbz3w5")
VER = "5.21.0"


def guid_new():
    import uuid
    return uuid.uuid4().hex


def opener(jar):
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def post(op, path, obj=None, raw=None, headers=None):
    data = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b"")
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    hdrs = dict(headers or {})
    if "Content-Type" not in hdrs:
        # 表单接口（oauth）必须用 x-www-form-urlencoded，否则服务端回 901399
        hdrs["Content-Type"] = ("application/x-www-form-urlencoded"
                                if raw is not None else "application/json")
    for k, v in hdrs.items():
        req.add_header(k, v)
    with op.open(req, timeout=25) as r:
        return r.status, dict(r.headers), r.read()


def load_jar(path):
    jar = http.cookiejar.LWPCookieJar(path)
    if os.path.exists(path):
        try:
            jar.load(ignore_discard=True)
        except Exception:
            pass
    return jar


def save_jar(jar, path):
    try:
        jar.save(ignore_discard=True)
    except Exception:
        pass


def step_captcha(a):
    jar = load_jar(a.cookies)
    op = opener(jar)
    st, hdr, body = post(op, "/portal/union/pc/getImgCode", {"guid": a.guid})
    save_jar(jar, a.cookies)
    with open(a.png, "wb") as f:
        f.write(body)
    os.chmod(a.png, 0o644)
    return {"ok": st == 200 and body[:4] == b"\x89PNG", "status": st,
            "png": a.png, "bytes": len(body), "guid": a.guid}


def step_sms(a, phone, imgcode):
    jar = load_jar(a.cookies)
    op = opener(jar)
    st, hdr, body = post(op, "/portal/union/pc/getSmsCode",
                         {"phone": phone, "imgCode": imgcode, "guid": a.guid})
    save_jar(jar, a.cookies)
    return {"status": st, "resp": _j(body)}


def step_login(a, phone, smscode):
    jar = load_jar(a.cookies)
    op = opener(jar)
    st, hdr, body = post(op, "/portal/union/pc/login",
                         {"phone": phone, "smsCode": smscode,
                          "guid": a.guid, "versionName": VER})
    save_jar(jar, a.cookies)
    d = _j(body)
    tok = ((d or {}).get("data") or {}).get("game", {}).get("token")
    if not tok:
        return {"ok": False, "step": "login", "resp": d}
    return renew(a, tok, source="sms-login")


def _read_conf(conf):
    old = {}
    if os.path.exists(conf):
        for line in open(conf, encoding="utf-8", errors="replace"):
            m = re.match(r"^([A-Z_]+)=(.*)$", line.strip())
            if m:
                old[m.group(1)] = m.group(2)
    return old


def _oauth_refresh(rt, union_token):
    body = urllib.parse.urlencode(dict(OAUTH, grant_type="refresh_token",
                                       refresh_token=rt, token=union_token)).encode()
    st, hdr, rb = post(opener(http.cookiejar.CookieJar()), "/goc/auth/oauth/token", raw=body)
    d = _j(rb) or {}
    return (d.get("data") or {}).get("access_token"),            (d.get("data") or {}).get("refresh_token") or rt, d


def renew(a, union_token, source="token"):
    conf = os.path.join(a.dir, a.conf)
    old = _read_conf(conf)

    at = rt = None
    d = {}
    used = source

    # 先用 refresh_token 续（不断链，不需要重新登录）；失败再退回 znxl 全量换
    if old.get("REFRESH_TOKEN"):
        at, rt, d = _oauth_refresh(old["REFRESH_TOKEN"], union_token)
        if at:
            used = source + "+refresh"

    if not at:
        body = urllib.parse.urlencode(dict(OAUTH, token=union_token)).encode()
        st, hdr, rb = post(opener(http.cookiejar.CookieJar()), "/goc/auth/oauth/token", raw=body)
        d = _j(rb) or {}
        at = (d.get("data") or {}).get("access_token")
        rt = (d.get("data") or {}).get("refresh_token")
        used = source
        if not at:
            return {"ok": False, "step": "oauth", "resp": d}

    req_path = "/goc/portal/api/sdk/socks5/getUserPass"
    st2, hdr2, rb2 = post(opener(http.cookiejar.CookieJar()), req_path,
                          raw=b"{}", headers={"Authorization": "Bearer " + at,
                                           "Content-Type": "application/json"})
    d2 = _j(rb2) or {}
    data = d2.get("data") or {}
    acct, pwd = data.get("socks5Account"), data.get("socks5Password")
    if not (acct and pwd):
        return {"ok": False, "step": "getUserPass", "resp": d2}

    old.update({"S5_ACCOUNT": acct, "S5_SECRET": pwd,
                "UNION_TOKEN": union_token,
                "REFRESH_TOKEN": rt or "",
                "UPDATED": _now()})
    tmp = conf + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# ytpanel config (chmod 600)" + chr(10))
        for k in ("NODE_IP", "NODE_PORT", "S5_ACCOUNT", "S5_SECRET", "LAN_CIDR",
                  "UNION_TOKEN", "REFRESH_TOKEN", "UPDATED"):
            if old.get(k) is not None:
                f.write("%s=%s" % (k, old[k]) + chr(10))
    os.chmod(tmp, 0o600)
    os.replace(tmp, conf)

    # 续期成功后默认开启每日自动续期（用户可在页面关掉）
    try:
        open(os.path.join(a.dir, "autorenew.on"), "w").close()
    except Exception:
        pass

    restarted = False
    if not a.no_restart:
        try:
            subprocess.run([os.path.join(a.dir, "ytctl.sh"), "restart"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
            restarted = True
        except Exception:
            pass
    return {"ok": True, "source": used, "account": acct,
            "secret_tail": "***" + pwd[-2:],
            "expires_in": (d.get("data") or {}).get("expires_in"),
            "conf": conf, "restarted": restarted, "secret": pwd}


def step_whois(a):
    conf = os.path.join(a.dir, a.conf)
    out = {}
    if os.path.exists(conf):
        for line in open(conf, encoding="utf-8", errors="replace"):
            m = re.match(r"^([A-Z_]+)=(.*)$", line.strip())
            if m:
                k, v = m.group(1), m.group(2)
                if k in ("S5_SECRET", "UNION_TOKEN"):
                    v = v[:14] + "***"
                out[k] = v
    return {"ok": True, "conf": out}


def _j(b):
    try:
        return json.loads(b)
    except Exception:
        return {"raw": b[:200].decode("utf-8", "replace")}


def _now():
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["captcha", "sms", "login", "token", "whois"])
    p.add_argument("args", nargs="*")
    p.add_argument("--dir", default="/data/ytproxy")
    p.add_argument("--conf", default="ytpanel.conf")
    p.add_argument("--guid", default=None)
    p.add_argument("--no-restart", action="store_true")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    a.cookies = os.path.join(a.dir, "login.cookies")
    a.png = os.path.join(a.dir, "captcha.png")
    a.guid = a.guid or guid_new()

    if a.cmd == "captcha":
        r = step_captcha(a)
    elif a.cmd == "sms":
        r = step_sms(a, a.args[0], a.args[1])
    elif a.cmd == "login":
        r = step_login(a, a.args[0], a.args[1])
    elif a.cmd == "token":
        r = renew(a, a.args[0])
    else:
        r = step_whois(a)

    if a.json:
        print(json.dumps(r, ensure_ascii=False))
    else:
        for k, v in r.items():
            print("%s: %s" % (k, v))
    return 0 if r.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())