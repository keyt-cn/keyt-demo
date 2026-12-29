# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）完整验证示例
=============================

覆盖：机器码生成、拼请求、RSA 验签、时间窗、业务态分支、错误码提示。

依赖：
    pip install cryptography

使用前改三处：
    USER_ID   —— 后台给你的账号标识
    APP_NAME  —— 你在后台创建的应用名（定了不要改）
    CARD      —— 一张测试卡密
    PUBLIC_KEY_PEM —— 平台 RSA 公钥（后台或对接包里复制）

重要前提（写进注释，避免误解）：
    这是网络验证，必须联网。客户端只保存卡密，不缓存验证结果，
    每次启动都要重新验证。没有离线授权。
"""

import base64
import hashlib
import sys
import time
import urllib.parse
import urllib.request
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# ---------------------------------------------------------------- 配置

USER_ID = "your_account_id"
APP_NAME = "your_app_name"
CARD = "TEST-CARD-0001"

PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
在此粘贴平台 RSA 公钥（2048 位）
-----END PUBLIC KEY-----
"""

API_BASE = "https://www.keyt.cn/kami"
TIMEOUT = 8                     # 秒，一定要设，不要无限等
TIME_WINDOW = 600               # 服务端时间戳与本机时间的允许偏差（秒）

# ---------------------------------------------------------------- 机器码

def machine_code():
    """12 位大写十六进制 + MAC 后缀。漏掉后缀会报 device_mismatch。"""
    return uuid.UUID(int=uuid.getnode()).hex[-12:].upper() + "MAC"

# ---------------------------------------------------------------- 请求

def build_request(card, mac, want_core=False, lang="python"):
    ts = time.strftime("%Y%m%d%H%M%S")     # 14 位
    t_unix = str(int(time.time()))         # 10 位
    nonce = uuid.uuid4().hex               # 每次请求都要换

    params = {
        "card": card,
        "mac": mac,
        "app": APP_NAME,
        "heart": "1",
        "t": ts,
        "_t": t_unix,
        "_n": nonce,
    }
    if want_core:
        params["_core"] = "1"
        params["_lang"] = lang

    query = urllib.parse.urlencode(params)
    url = f"{API_BASE}/{USER_ID}/check.php?{query}"
    req = urllib.request.Request(url, headers={"X-Kami-SigVer": "2"})
    return req, nonce

def fetch(req):
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8")

# ---------------------------------------------------------------- 验签

def parse_response(body):
    """响应格式：<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>"""
    parts = body.strip().split("|")
    if len(parts) < 5:
        raise ValueError(f"响应段数异常（{len(parts)} 段）：{body[:120]}")

    data, ts = parts[0], parts[1]
    md5_sign = ""
    rsa_b64 = ""
    for seg in parts[2:]:
        if seg.startswith("sign="):
            md5_sign = seg[5:]
        elif seg.startswith("rsa="):
            rsa_b64 = seg[4:]
    if not rsa_b64:
        raise ValueError("响应里没有 rsa 签名（是不是漏了 X-Kami-SigVer: 2？）")
    return data, ts, md5_sign, rsa_b64

def verify_signature(card, data, ts, rsa_b64):
    """签名原文固定五段，只用值，顺序不能换。"""
    raw = f"{USER_ID}|{APP_NAME}|{card}|{data}|{ts}".encode("utf-8")
    sig = base64.b64decode(rsa_b64)
    if len(sig) != 256:
        raise ValueError(f"签名长度异常：{len(sig)} 字节（RSA-2048 应为 256）")

    pub = serialization.load_pem_public_key(PUBLIC_KEY_PEM)
    pub.verify(sig, raw, padding.PKCS1v15(), hashes.SHA256())   # PKCS#1 v1.5，不是 PSS

def check_time_window(ts):
    drift = abs(time.time() - int(ts))
    if drift > TIME_WINDOW:
        raise ValueError(f"时间偏差过大：{int(drift)} 秒")
    return int(drift)

# ---------------------------------------------------------------- 错误码

ERROR_MAP = {
    "empty_card":        ("请输入卡密", "input"),
    "invalid_card":      ("卡密格式不正确，请检查后重新输入", "input"),
    "card_not_found":    ("卡密不存在，请核对后重试", "input"),
    "expired":           ("卡密已到期，续费后可继续使用", "renew"),
    "too_frequent":      ("操作太频繁，请稍后再试", "cooldown"),
    "device_mismatch":   ("这台设备未授权，请联系客服解绑", "support"),
    "online_limit_reached": ("已在其他设备登录，请先退出或联系客服", "support"),
    "banned":            ("该卡密已被停用，请联系客服", "support"),
    "trial_used":        ("本机已使用过试用，购买后即可继续使用", "renew"),
    "trial_no_mac":      ("无法识别这台设备，请联系客服协助开通试用", "support"),
    "system_locked":     ("服务暂时不可用，请稍后重试", "retry"),
}

def handle_business(data, mac):
    if data == "ok":
        return True, "授权成功"

    if data.startswith("error|"):
        code = data.split("|", 1)[1]
        text, action = ERROR_MAP.get(code, (f"未知错误（{code}），请联系客服", "support"))
        if action == "support":
            text += f"\n机器码：{mac}（请复制给客服）"
        return False, text

    return False, f"未知响应：{data[:80]}"

# ---------------------------------------------------------------- 主流程

def verify(card, want_core=False, lang="python"):
    mac = machine_code()
    req, _nonce = build_request(card, mac, want_core, lang)

    try:
        body = fetch(req)
    except urllib.error.HTTPError as e:
        return False, f"服务端返回 HTTP {e.code}，请稍后重试", None
    except Exception as e:
        return False, f"网络连接失败：{e}\n请检查网络后重试", None

    try:
        data, ts, _md5, rsa_b64 = parse_response(body)
    except ValueError as e:
        return False, f"响应解析失败：{e}", None

    # 先验签，再解析业务态。顺序不能反。
    try:
        verify_signature(card, data, ts, rsa_b64)
    except Exception as e:
        return False, f"响应校验失败（连接可能被篡改）：{e}", None

    try:
        drift = check_time_window(ts)
    except ValueError as e:
        return False, f"{e}，请校准系统时间后重试", None

    # 防重放第二层：服务端会在 data 里回带本次请求的 nonce（形如 |n=<nonce>）。
    # 对不上说明这条响应不是回复这次请求的（被录包重放），必须拒绝。
    if f"n={_nonce}" not in "|" + data:
        return False, "响应与本次请求不匹配（疑似重放），请重试", None

    ok, msg = handle_business(data, mac)
    return ok, msg, (data, body, drift)

def main():
    ok, msg, extra = verify(CARD)
    print(msg)
    if ok and extra:
        data, body, drift = extra
        print(f"时间偏差 {drift} 秒（正常）")
        print(f"原始响应：{body[:160]}")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())