# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）自助解绑示例
=============================

用户换电脑/换设备时，自己在客户端调用 `act=self_unbind` 解除卡密绑定，
随后可以在新设备重新验证。无需管理员登录。

接口：
    GET https://www.keyt.cn/kami/<USER_ID>/check.php
        ?act=self_unbind&card=<卡密>&mac=<机器码>&app=<APP_NAME>&_t=<Unix秒>&_n=<nonce>
    请求头：X-Kami-SigVer: 2

响应与验证接口同一套格式，必须验签 + 校验时间窗 + 核对 n=：
    ok|解绑成功，扣除 24 小时，剩余约 23.5 小时|<ts>|sign=...|alg=RS256|rsa=...
    ok|终身卡解绑成功，不扣费|...
    error|unbind_disabled|...

注意：
  - 成功是 ok|解绑成功...，不是 ok|valid/ok|activate，判断第一段 == "ok" 即可；
  - 是否允许自助解绑（后台卡密「自助解绑」开关）、扣不扣时长、每日免费次数、
    每日自助解绑次数，全部由开发者后台配置，客户端只展示服务端返回的文案；
  - 卡密未开启开关时返回 error|unbind_disabled，提示用户联系管理员到后台开启。

运行：python examples/python/self_unbind.py（需与 verify.py 同目录，依赖 cryptography）
"""

import sys
import time
import urllib.parse
import urllib.request
import uuid

from verify import (
    API_BASE, APP_NAME, CARD, TIMEOUT, USER_ID,
    check_time_window, machine_code, parse_response, verify_signature,
)

# 自助解绑错误码 → 用户提示（未列出的错误码如果是中文提示，原样展示）
UNBIND_ERRORS = {
    "unbind_disabled": "该卡密未开启自助解绑，请联系管理员在后台开启（机器码：{mac}）",
    "not_bound": "当前卡密没有绑定设备，无需解绑，请直接验证",
    "not_activated": "卡密尚未激活，请先验证/激活后再解绑",
    "card_not_found": "卡密不存在，请核对后重试",
    "missing_params": "请求参数不完整，请检查卡密、机器码与应用名",
    "app_not_found": "应用不存在，请核对账号标识与应用名",
    "config_error": "应用配置缺失，请联系管理员",
    "expired": "卡密已过期，无法解绑",
}


def self_unbind(card, mac=None):
    """调用自助解绑。返回 (是否成功, 提示文案)。"""
    mac = mac or machine_code()
    nonce = uuid.uuid4().hex  # 每次请求都要换

    params = {
        "act": "self_unbind",
        "card": card,
        "mac": mac,
        "app": APP_NAME,
        "_t": str(int(time.time())),
        "_n": nonce,
    }
    url = f"{API_BASE}/{USER_ID}/check.php?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"X-Kami-SigVer": "2"})

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read().decode("utf-8")
    except Exception as e:
        return False, f"网络连接失败：{e}，请稍后重试"

    try:
        data, ts, _md5, rsa_b64 = parse_response(body)
        verify_signature(card, data, ts, rsa_b64)   # 先验签
        check_time_window(ts)
    except Exception as e:
        return False, f"响应校验失败：{e}"

    # 防重放第二层：响应 data 分段里必须回带本次请求的 _n
    if ("n=" + nonce) not in data.split("|"):
        return False, "响应与本次请求不匹配（疑似重放），请重试"

    parts = data.split("|")
    if parts and parts[0] == "ok":
        # 成功：提示文案在第二段（不要把后面的 n=... 拼进来）
        msg = parts[1] if len(parts) > 1 and parts[1] else "解绑成功"
        return True, msg

    if parts and parts[0] == "error":
        code = parts[1] if len(parts) > 1 else "unknown"
        if code in UNBIND_ERRORS:
            return False, UNBIND_ERRORS[code].format(mac=mac)
        # 服务端直接返回的中文提示（如“今日自助解绑次数已达上限（1次），请明日再试”）原样展示
        return False, code

    return False, f"未知响应：{data[:80]}"


if __name__ == "__main__":
    ok, msg = self_unbind(CARD)
    print(("解绑成功：" if ok else "解绑失败：") + msg)
    sys.exit(0 if ok else 1)
