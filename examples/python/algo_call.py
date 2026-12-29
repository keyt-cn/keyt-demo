# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）服务端算法调用示例
===================================

后台「服务端算法」页上传一个纯计算函数（入口固定 function ktr_algo($input, $ctx)）。
调用时客户端只发 input、收结果，算法代码永远不下发。

协议（POST JSON）：
    POST https://www.keyt.cn/kami/<USER_ID>/algo_api.php
    Content-Type: application/json

    {
      "app":  "应用名",
      "card": "卡密",
      "mac":  "机器码（12 位大写十六进制 + MAC）",
      "_n":   "8~64 位随机串（[A-Za-z0-9_-]，推荐 32 位 hex）",
      "_t":   当前 Unix 秒（±600 秒）,
      "input": 任意 JSON（序列化后 <= 16KB）
    }

成功响应 JSON：
    {"ok": true, "result": <函数返回值>, "result_b64": "<结果 JSON 文本的 Base64>",
     "n": "<原样回显 _n>", "ts": <Unix 秒>, "alg": "RS256", "rsa": "<Base64 签名>"}

失败响应 JSON：
    {"ok": false, "code": "<错误码>", "msg": "<说明>"}

必须验签后才使用结果：
    1) ok === true、alg == "RS256"、rsa 非空；
    2) n 与本次 _n 一致，|本机时间 - ts| <= 600；
    3) 签名原文（7 段，用 | 连接）：
           <USER_ID>|<APP_NAME>|<卡密>|algo|<本次 _n>|<响应 ts>|<result_b64>
       用平台 RSA 公钥（PKCS#1 v1.5 + SHA-256）验签，Base64 解码后应为 256 字节；
    4) 验签通过后，Base64 解码 result_b64 得到结果 JSON 文本——不要直接信任未验签的 result。

限制：同一卡密基础 30 次/分钟；不绑定卡按在线上限（max_online）放大，封顶 300 次/分钟；
      同一 IP 300 次/分钟；后台「限流白名单」内的账号豁免次数限流；
      单次执行 CPU <= 2 秒、内存 64MB、输入 <= 16KB、输出 <= 64KB；调用不扣卡密时长、不计心跳。

常用错误码（ok=false 时的 code）：
    algo_not_configured  该应用未配置/未启用服务端算法（去后台保存算法）
    too_frequent         调用太频繁，稍后重试
    input_too_large      input 超过 16KB
    bad_timestamp        _t 超出 ±600 秒
    device_mismatch / invalid_card / expired / banned / not_activated  卡密或设备问题
    algo_error           算法执行出错（看算法代码/输入）
    result_too_large     返回值超过 64KB
    sign_unavailable     服务端签名暂时不可用
"""

import base64
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# ---------------------------------------------------------------- 配置（改成你自己的）

USER_ID = "your_account_id"
APP_NAME = "your_app_name"
CARD = "TEST-CARD-0001"

PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----
"""

API_URL = f"https://www.keyt.cn/kami/{USER_ID}/algo_api.php"
TIMEOUT = 15
TIME_WINDOW = 600


def machine_code():
    import uuid as _uuid
    return _uuid.UUID(int=_uuid.getnode()).hex[-12:].upper() + "MAC"


def call_algo(inp, card=CARD, mac=None):
    """调用服务端算法。成功返回 (True, 结果对象)；失败返回 (False, 提示文本)。"""
    mac = mac or machine_code()
    nonce = uuid.uuid4().hex
    now = int(time.time())
    payload = {
        "app": APP_NAME,
        "card": card,
        "mac": mac,
        "_n": nonce,
        "_t": now,
        "input": inp,
    }
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "KeytAlgoDemo/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            j = json.loads(raw)
            return False, f"HTTP {e.code}：{j.get('code', '')} {j.get('msg', '')}".strip()
        except Exception:
            return False, f"HTTP {e.code}：{raw[:160]}"
    except Exception as e:
        return False, f"网络连接失败：{e}"

    try:
        j = json.loads(raw)
    except Exception:
        return False, f"响应不是合法 JSON：{raw[:160]}"

    if not j.get("ok"):
        code = j.get("code", "unknown")
        msg = j.get("msg", "")
        return False, f"算法调用失败（{code}）：{msg}"

    # ---- 以下校验任何一步不通过，都不要使用结果 ----
    if j.get("n") != nonce:
        return False, "响应 n 与本次请求不一致（疑似重放）"
    try:
        ts = int(j.get("ts", 0))
    except Exception:
        return False, "响应 ts 非法"
    if abs(time.time() - ts) > TIME_WINDOW:
        return False, "响应时间戳与本机相差超过 600 秒，请校准系统时间"

    if j.get("alg") != "RS256" or not j.get("rsa"):
        return False, "响应缺少 RSA 签名（alg/rsa）"

    result_b64 = str(j.get("result_b64", ""))
    raw_sig = f"{USER_ID}|{APP_NAME}|{card}|algo|{nonce}|{ts}|{result_b64}".encode("utf-8")
    try:
        sig = base64.b64decode(j["rsa"])
        if len(sig) != 256:
            return False, f"RSA 签名长度异常：{len(sig)} 字节（应为 256）"
        pub = serialization.load_pem_public_key(PUBLIC_KEY_PEM)
        pub.verify(sig, raw_sig, padding.PKCS1v15(), hashes.SHA256())
    except Exception as e:
        return False, f"算法结果验签失败：{e}"

    # 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
    try:
        result_json = base64.b64decode(result_b64).decode("utf-8")
        return True, json.loads(result_json)
    except Exception as e:
        return False, f"result_b64 解码失败：{e}"


if __name__ == "__main__":
    ok, data = call_algo({"hello": "world"})
    if ok:
        print("算法返回：", data)
        sys.exit(0)
    print("失败：", data)
    sys.exit(1)
