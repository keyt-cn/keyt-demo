# 卡密通 · 免费网络验证接入示例

> 卡密通（keyt.cn）是一个面向软件开发者的软件授权验证平台。开发者在后台生成卡密、绑定用户设备，软件启动时向卡密通服务器校验授权，通过后才进入功能。面向正规开发者永久免费，无卡密数量上限，API 不限制调用次数，支持 Python、C#、C++、Java、Go、PHP、JavaScript、易语言、按键精灵、Android 等语言接入。

本仓库是**最小可运行示例**，展示如何在自己的软件里接入卡密通网络验证：请求签名、RSA 验签、机器码采集、心跳保活。不含任何私有代码，全部基于公开接口。

## English

Keyt.cn is a free software licensing and network verification platform for developers. This repo contains minimal, runnable examples of integrating card-key based license verification (request signing, RSA-SHA256 response verification, heartbeat keep-alive) in Python, C# and PHP.

## 目录

| 文件 | 说明 |
|---|---|
| `python/example.py` | Python 完整示例：机器码采集、验证请求、RSA 验签、55 秒心跳线程 |
| `csharp/Program.cs` | C# 示例：`HttpClient` + `RSA.VerifyData` 验签 |
| `php/example.php` | PHP 示例：`curl` + `openssl_verify` 服务端验签 |

## 快速开始

1. 在 [keyt.cn](https://www.keyt.cn/) 免费开通开发者账号，创建应用，记下 **用户名** 与 **应用名**。
2. 在后台生成一张测试卡密。
3. 打开示例文件，把顶部的 `USER_ID`、`APP_NAME`、`CARD` 换成你自己的值。
4. 运行，看到 `授权成功` 即接入完成。

> 示例里的账号、应用名、卡密均为占位符，请勿直接使用。

## 完整对接包

除上面的最小示例外，平台提供完整对接包（含 Python 验证模块、原生组件、《给 AI 的任务书》）：

- 下载：[Releases · keyt-developer-kit-v1.0.zip](https://github.com/keyt-cn/keyt-demo/releases/download/v1.0/keyt-developer-kit-v1.0.zip)
- 在线查看：[开发者说明](docs/开发者说明.txt) · [给 AI 的任务书](docs/给AI的任务书.txt)

## 接口说明

验证请求（GET）：

```
https://www.keyt.cn/kami/<USER_ID>/check.php
  ?card=<卡密>
  &mac=<机器码>
  &app=<应用名>
  &heart=1
  &t=<YYYYMMDDHHMMSS>
  &_t=<Unix 秒>
  &_n=<32 位随机 hex>
```

请求头必须带 `X-Kami-SigVer: 2`，否则服务端只返回旧版 MD5 字段，不返回 RSA 签名。

响应格式（纯文本一行）：

```
<业务数据>|<ts>|sign=<md5>|alg=RS256|rsa=<base64 签名>
```

签名原文固定为：

```
USER_ID|APP_NAME|card|data|ts
```

用平台 RSA 公钥（RSA-2048 / PKCS#1 v1.5 / SHA-256）验证 `rsa` 字段，Base64 解码后应为 256 字节。验签通过后再解析 `<业务数据>`，并核对响应里的 `n=` 与本次请求的 `_n` 一致、`|本机时间 - ts| <= 600`。

`sign=` 的 MD5 只是老客户端兼容字段，不能作为安全依据。

## 心跳

首次验证成功后，每 55 秒发一次心跳（同样的参数，但**不带** `_core` 与 `_lang`）。心跳失败按 5 / 15 / 30 秒退避重试，连续 3 次失败退出程序。

## 机器码

桌面端建议用 CPU 序列号 + 磁盘卷序列号组合，移动端用 Android ID。**同一台设备每次生成的机器码必须一致**，否则会触发 `device_mismatch`。

## 常见错误码

| 错误码 | 含义 |
|---|---|
| `invalid_card` / `card_not_found` | 卡密无效或不存在 |
| `expired` | 卡密已过期 |
| `device_mismatch` | 设备不匹配，需在后台解绑 |
| `banned` | 卡密已被封禁 |
| `too_frequent` | 验证过于频繁，稍后重试（非致命） |
| `online_limit_reached` | 在线设备数已达上限 |

## 相关链接

- 开发者文档：<https://www.keyt.cn/docs/>
- 产品说明：<https://www.keyt.cn/about.php>
- 常见问题：<https://www.keyt.cn/blog/article/software-license-faq.html>

## 许可

MIT
