# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）云端核心下发示例
=================================

核心代码不打进安装包，验证通过后从服务端取回，在内存里执行、不落盘。

打包时把核心模块排除（Nuitka）：
    python -m nuitka --standalone --nofollow-import-to=core_app main.py

服务端核心的入口签名固定：
    def main(result=None)
"""

import sys
import threading
import types

from verify import (machine_code, build_request, fetch, parse_response,
                    verify_signature, check_time_window, CARD, APP_NAME)

_core_cache = None               # 只存内存，进程退出即消失
_core_lock = threading.Lock()

def fetch_core(card, lang="python", retries=(2, 5, 10)):
    """取核心。失败按 2/5/10 秒退避重试 3 次。"""
    mac = machine_code()
    last_err = None

    for delay in retries:
        try:
            req, _ = build_request(card, mac, want_core=True, lang=lang)
            body = fetch(req)
            data, ts, _md5, rsa_b64 = parse_response(body)
            verify_signature(card, data, ts, rsa_b64)
            check_time_window(ts)

            if not data.startswith("ok"):
                raise RuntimeError(f"服务端返回：{data[:120]}")
            return body
        except Exception as e:
            last_err = e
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
            body = fetch_core(card, lang)
            _core_cache = extract_core_source(body, lang)
        return _core_cache

def extract_core_source(body, lang):
    """
    从验证响应里取出核心内容。

    注意：核心内容附在业务数据段里，具体分隔方式以官方对接包为准
    （对接包里的 python 模块已封装好解析逻辑，建议直接使用）。
    这里给一个保守实现：把 data 段里除状态标记外的部分当作源码。
    """
    data = body.split("|", 1)[0]
    # data 形如 ok 或 ok<内容>；若对接包给出专用字段，按对接包解析
    if data.startswith("ok"):
        return data[2:].lstrip("\r\n")
    return ""

# ---------------------------------------------------------------- 主程序

def main():
    # 1) 先做一次普通验证
    mac = machine_code()
    req, _ = build_request(CARD, mac)
    try:
        body = fetch(req)
    except Exception as e:
        print(f"网络连接失败：{e}")
        return 1

    data, ts, _md5, rsa_b64 = parse_response(body)
    verify_signature(CARD, data, ts, rsa_b64)
    check_time_window(ts)

    if data != "ok":
        print(f"验证未通过：{data}")
        return 1

    # 2) 取核心并执行
    try:
        src = get_core(CARD)
    except RuntimeError as e:
        # 显式降级：不能静默跳过，否则等于给了一个断网绕过核心的后门
        print(f"{e}\n请检查网络后重试")
        return 1

    if not src.strip():
        print("未取到核心内容，请确认后台已上传核心文件")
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