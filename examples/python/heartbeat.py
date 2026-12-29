# -*- coding: utf-8 -*-
"""
卡密通（keyt.cn）心跳示例
=========================

心跳是续租，不是打招呼：
  - 间隔 55 秒（不低于 50 秒）
  - 失败按 5 / 15 / 30 秒退避
  - 连续失败 5 次退出（可配置 3–5 次）

55 秒的来源：
  - 服务端在线判定阈值 ONLINE_THRESHOLD = 120 秒：最后一次心跳 120 秒内算在线；
  - 后台「验证限制」开启后，同一机器码冷却 HEARTBEAT_COOLDOWN = 49 秒；
  - 55 秒既大于 49 秒冷却，又给 120 秒阈值留出约一次失败重试的余量（>=50 秒即可）。

依赖同 verify.py（cryptography）。
"""

import sys
import threading
import time

from verify import (machine_code, build_request, fetch, parse_response,
                    verify_signature, check_time_window, CARD)

HEARTBEAT_INTERVAL = 55          # 秒
HEARTBEAT_MIN = 50               # 下限，不要改小
BACKOFF = (5, 15, 30)            # 失败后的等待序列
MAX_FAILS = 5                    # 连续失败上限

class Heartbeat(threading.Thread):
    """后台心跳线程。daemon=True，主程序退出它自动结束。"""

    def __init__(self, card, on_lost, on_warn=None):
        super().__init__(daemon=True)
        self.card = card
        self.on_lost = on_lost          # 授权失效时的回调
        self.on_warn = on_warn or (lambda msg: None)
        self._stop = threading.Event()
        self.fails = 0
        self.last_ok = time.time()

    def stop(self):
        self._stop.set()

    # ---------------------------------------------------------- 单次心跳

    def beat(self):
        mac = machine_code()
        req, nonce = build_request(self.card, mac)   # 心跳不带 _core / _lang
        body = fetch(req)
        data, ts, _md5, rsa_b64 = parse_response(body)
        verify_signature(self.card, data, ts, rsa_b64)
        check_time_window(ts)

        # 防重放：响应 data 里应回带本次 nonce
        if ("n=" + nonce) not in data.split("|"):
            raise RuntimeError("响应与本次请求不匹配（疑似重放）")
        return data

    # ---------------------------------------------------------- 主循环

    def run(self):
        while not self._stop.is_set():
            try:
                data = self.beat()
                parts = data.split("|")
                if parts[0] == "ok":
                    self.fails = 0
                    self.last_ok = time.time()
                    wait = HEARTBEAT_INTERVAL
                else:
                    code = parts[1] if len(parts) > 1 else "unknown"
                    if code == "too_frequent":
                        # 频率保护属于临时失败：等下一个正常周期再试
                        self.on_warn("心跳过于频繁，将在下一周期重试")
                        wait = HEARTBEAT_INTERVAL
                    else:
                        # 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
                        self.on_lost(f"授权已失效（{code}），请检查卡密状态")
                        break
            except Exception as e:
                self.fails += 1
                wait = BACKOFF[min(self.fails - 1, len(BACKOFF) - 1)]

                # 第 1 次失败只提示，不拦功能；第 3 次开始提示要拦
                if self.fails == 1:
                    self.on_warn("网络连接不稳定，正在重试…")
                elif self.fails >= 3:
                    self.on_warn("网络连接失败，请检查网络后重试")

                if self.fails >= MAX_FAILS:
                    self.on_lost(f"无法连接验证服务器（连续 {self.fails} 次失败）")
                    break

            if self._stop.wait(wait):
                break

# ---------------------------------------------------------------- 用法

def demo():
    def lost(msg):
        print("【授权失效】", msg)
        sys.exit(1)

    def warn(msg):
        print("【提示】", msg)

    hb = Heartbeat(CARD, lost, warn)
    hb.start()
    try:
        while True:
            time.sleep(1)      # 主程序在这里干活
    except KeyboardInterrupt:
        hb.stop()

if __name__ == "__main__":
    demo()