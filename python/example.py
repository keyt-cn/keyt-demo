# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）网络验证最小示例

依赖：
    pip install requests cryptography

用法：
    1. 把下面的 USER_ID / APP_NAME / CARD 改成你自己的
    2. python example.py
    3. 看到「授权成功」即接入完成
"""
import base64
import threading
import time
import uuid

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# ===================== 改成你自己的 =====================
USER_ID = "your_user_id"      # 卡密通后台账号
APP_NAME = "your_app_name"    # 卡密通后台的应用名
CARD = "TEST-CARD-0000"       # 后台生成的测试卡密
LANG = "python"               # 云端核心语言，不取核心时用不到
# ========================================================

BASE = "https://www.keyt.cn"
HEARTBEAT_SEC = 55
TIME_TOLERANCE = 600

PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----"""

PUBKEY = serialization.load_pem_public_key(PUBLIC_KEY_PEM)
DEVICE_ID = (f"{uuid.getnode():012X}"[-12:]) + "MAC"   # 12 位大写 + MAC


def parse_and_verify(raw, expect_nonce):
    """解析签名响应并完成 RSA 验签，返回业务数据字符串。"""
    marker = "|sign="
    idx = raw.find(marker)
    if idx < 0:
        raise ValueError("响应缺少 sign 字段")

    body = raw[:idx]
    sep = body.rfind("|")
    data, ts = body[:sep], body[sep + 1:].strip()

    if not ts.isdigit():
        raise ValueError("时间戳格式错误")
    if abs(time.time() - int(ts)) > TIME_TOLERANCE:
        raise ValueError("本机时间与服务器相差过大，请校准系统时间")

    rsa_part = raw.split("|rsa=", 1)
    if len(rsa_part) < 2:
        raise ValueError("响应缺少 rsa 字段，检查请求头 X-Kami-SigVer")
    sig = base64.b64decode(rsa_part[1].strip())
    if len(sig) != 256:
        raise ValueError(f"签名长度异常：{len(sig)}")

    origin = f"{USER_ID}|{APP_NAME}|{CARD}|{data}|{ts}".encode("utf-8")
    try:
        PUBKEY.verify(sig, origin, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise ValueError("RSA 验签失败，响应可能被篡改")

    if ("n=" + expect_nonce) not in data.split("|"):
        raise ValueError("nonce 不一致，疑似重放")

    return data


def check(heart=False, with_core=False):
    nonce = uuid.uuid4().hex
    now = int(time.time())
    params = {
        "card": CARD,
        "mac": DEVICE_ID,
        "app": APP_NAME,
        "heart": "1",
        "t": time.strftime("%Y%m%d%H%M%S"),
        "_t": str(now),
        "_n": nonce,
    }
    if with_core:
        params["_core"] = "1"
        params["_lang"] = LANG

    resp = requests.get(
        f"{BASE}/kami/{USER_ID}/check.php",
        params=params,
        headers={"X-Kami-SigVer": "2", "User-Agent": "KeytDemo/1.0"},
        timeout=10,
    )
    resp.raise_for_status()
    data = parse_and_verify(resp.text.strip(), nonce)
    return data


def heartbeat_loop():
    """后台线程：55 秒一次心跳。"""
    fails = 0
    while True:
        time.sleep(HEARTBEAT_SEC)
        try:
            data = check(heart=True)
            if data.startswith("error|"):
                print("[心跳] 授权失效：", data)
                break
            fails = 0
        except Exception as exc:
            fails += 1
            print(f"[心跳] 第 {fails} 次失败：{exc}")
            if fails >= 3:
                print("[心跳] 连续失败，退出")
                break
            time.sleep(min(5 * fails, 30))


def main():
    print("机器码：", DEVICE_ID)
    data = check(with_core=True)
    if data.startswith("error|"):
        print("验证失败：", data)
        return
    print("授权成功：", data)

    threading.Thread(target=heartbeat_loop, daemon=True).start()
    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
