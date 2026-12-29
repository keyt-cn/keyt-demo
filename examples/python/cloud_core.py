# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）云端核心下发示例
=================================

核心代码不打进安装包：验证成功时，服务端把核心内容附在同一条验证响应里下发，
客户端只在内存里执行、不落盘。

响应中的业务数据 data 形如：
    ok|valid|30|43200|n=<nonce>|core=<base64>[|core_lang=<lang>|core_sha=<sha256>]
    ok|activate|30|43200|n=<nonce>|core=...
    ok|permanent|n=<nonce>|core=...

  - core=（必填）：核心内容 Base64（python 为 UTF-8 源码；其它语言见对接包约定）
  - core_lang=（非 python 附带）：语言标识，客户端要核对与请求的 _lang 一致
  - core_sha=（非 python 附带）：core 解码后原始字节的 SHA-256（hex），用于完整性核对
  - 下发给 Python 时没有 core_lang / core_sha（服务端只为非 python 追加）

限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
打包时把核心模块排除（Nuitka）：
    python -m nuitka --standalone --nofollow-import-to=core_app main.py

服务端核心的入口签名固定：
    def main(result=None)
"""

import base64
import hashlib
import sys
import threading
import time
import types

from verify import (machine_code, build_request, fetch, parse_response,
                    verify_signature, check_time_window, CARD)

_core_cache = None               # 只存内存，进程退出即消失
_core_lock = threading.Lock()


def extract_core(data, expected_lang="python"):
    """
    从验签通过后的 data 里拆出核心内容。

    返回 (源码文本, 元信息 dict)；没有 core 段时返回 ("", {})。
    """
    core_b64 = ""
    core_lang = ""
    core_sha = ""
    for seg in data.split("|"):
        if seg.startswith("core="):
            core_b64 = seg[5:]
        elif seg.startswith("core_lang="):
            core_lang = seg[10:]
        elif seg.startswith("core_sha="):
            core_sha = seg[9:]

    if not core_b64:
        return "", {}

    try:
        raw = base64.b64decode(core_b64, validate=True)
    except Exception as e:
        raise RuntimeError(f"core 内容不是合法 Base64：{e}")

    if core_lang and core_lang != expected_lang:
        raise RuntimeError(f"核心语言不匹配：请求 {expected_lang}，服务端返回 {core_lang}")
    if core_sha and hashlib.sha256(raw).hexdigest() != core_sha:
        raise RuntimeError("核心完整性校验失败（core_sha 不一致）")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise RuntimeError(f"核心内容不是 UTF-8 文本：{e}")
    return text, {"lang": core_lang or expected_lang, "sha256": hashlib.sha256(raw).hexdigest()}


def fetch_core(card, lang="python", retries=(2, 5, 10)):
    """单独请求一次核心（带 _core=1）。失败按 2 / 5 / 10 秒退避，最后一次失败立即抛出。"""
    mac = machine_code()
    last_err = None

    for attempt, delay in enumerate(retries):
        try:
            req, nonce = build_request(card, mac, want_core=True, lang=lang)
            body = fetch(req)
            data, ts, _md5, rsa_b64 = parse_response(body)
            verify_signature(card, data, ts, rsa_b64)   # 先验签
            check_time_window(ts)
            if ("n=" + nonce) not in data.split("|"):
                raise RuntimeError("响应与本次请求不匹配（疑似重放）")

            parts = data.split("|")
            if parts[0] != "ok":
                code = parts[1] if len(parts) > 1 else "unknown"
                raise RuntimeError(f"验证未通过：{code}")

            src, meta = extract_core(data, lang)
            if not src:
                raise RuntimeError("响应里没有 core 段：请确认后台已为当前应用上传对应语言的核心")
            return src, meta
        except Exception as e:
            last_err = e
            if attempt < len(retries) - 1:
                time.sleep(delay)

    raise RuntimeError(f"核心加载失败：{last_err}")


def load_core(src, result=None):
    """在内存里加载执行。注意：用 compile+exec，不写文件。"""
    mod = types.ModuleType("core_app")
    mod.__dict__["__builtins__"] = __builtins__
    exec(compile(src, "<core>", "exec"), mod.__dict__)

    if not hasattr(mod, "main"):
        raise RuntimeError("核心缺少入口 main(result=None)")
    return mod.main(result)


def get_core(card, result=None, lang="python"):
    """带缓存的取用：一次运行只取一次核心。"""
    global _core_cache
    with _core_lock:
        if _core_cache is None:
            src, _meta = fetch_core(card, lang)
            _core_cache = src
        return _core_cache


def main():
    mac = machine_code()
    # 首次验证直接带 _core=1：验证成功时核心随同一条响应一起下发（只发一次请求）
    req, nonce = build_request(CARD, mac, want_core=True, lang="python")
    try:
        body = fetch(req)
    except Exception as e:
        print(f"网络连接失败：{e}")
        return 1

    try:
        data, ts, _md5, rsa_b64 = parse_response(body)
        verify_signature(CARD, data, ts, rsa_b64)   # 先验签，再解析 data
        check_time_window(ts)
    except Exception as e:
        print(f"响应校验失败：{e}")
        return 1

    if ("n=" + nonce) not in data.split("|"):
        print("响应与本次请求不匹配（疑似重放），请重试")
        return 1

    parts = data.split("|")
    if parts[0] != "ok":
        code = parts[1] if len(parts) > 1 else "unknown"
        print(f"验证未通过：{code}")
        return 1

    try:
        src, _meta = extract_core(data, "python")
    except RuntimeError as e:
        print(f"核心提取失败：{e}")
        return 1

    if not src.strip():
        # 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
        print("未取到核心内容：请确认后台已为当前应用上传 python 核心")
        return 1

    try:
        result = load_core(src, {"card": CARD, "mac": mac})
        print("核心执行结果：", result)
    except Exception as e:
        print(f"核心执行失败：{e}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
