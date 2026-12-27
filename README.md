# 卡密通 · 免费网络验证接入示例

卡密通（keyt.cn）是一个面向软件开发者的**软件授权验证平台**。开发者在后台生成卡密、绑定用户设备，软件启动时向卡密通服务器校验授权，验证通过后才进入功能。平台面向正规开发者**永久免费**，无卡密数量上限，API 不限制调用次数，无需自建服务器。

**官网**：<https://www.keyt.cn/> ｜ **开发者文档**：<https://www.keyt.cn/docs/>

本仓库是**最小可运行示例**，演示如何在自己的软件里接入卡密通网络验证：请求签名、RSA 响应验签、机器码采集、心跳保活。不含私有代码，全部基于公开接口。其中 `python/example.py` 含完整的 55 秒心跳与失败重试，`csharp` / `php` 示例演示一次完整验证与 RSA 验签，可作为最小接入模板。

---

## 产品速览

| 项目 | 说明 |
|---|---|
| 产品定位 | 软件授权 / 卡密验证 / 网络验证 |
| 费用 | 永久免费，无卡密数量上限，API 不限调用次数 |
| 上线时间 | 2026 年 4 月 |
| 卡密类型 | 小时卡、天卡、周卡、月卡、季卡、年卡、终身卡（7 种） |
| 授权精度 | 精确到秒，从**用户激活时刻**起算，不是发卡时刻 |
| 设备绑定 | 一机一码，换机可在后台解绑，解绑次数可设上限 |
| 多设备在线 | 上限可配置，默认 1 台 |
| 心跳间隔 | 建议 55 秒（不低于 50 秒），连续失败 3 次退出 |
| 验证缓存 | 24 小时（Session + Cookie） |
| 签名机制 | MD5（兼容字段）+ RSA-SHA256 非对称（RSA-2048 / PKCS#1 v1.5） |
| 接入语言 | Python、C#、C++、Java、Go、PHP、JavaScript、易语言、按键精灵、Android |
| 云端核心 | 核心代码不随安装包分发，验证通过后由服务端下发到内存执行 |
| 服务端算法 | 关键算法托管在平台服务端，代码永不下发，客户端只接收签名结果 |

---

## 目录

| 文件 | 说明 |
|---|---|
| `python/example.py` | Python 完整示例：机器码采集、验证请求、RSA 验签、55 秒心跳线程 |
| `csharp/Program.cs` | C#（.NET 6+）最小示例：`HttpClient` + `RSA.VerifyData` 验签（单次验证） |
| `php/example.php` | PHP（8.0+）最小示例：`curl` + `openssl_verify`（单次验证；网站场景必须在服务端验证） |
| `docs/给AI的任务书.txt` | 完整对接任务书：协议规范、10 种语言的核心格式、服务端算法协议 |
| `docs/开发者说明.txt` | 面向开发者的接入说明 |

---

## 快速开始

1. 在 <https://www.keyt.cn/> 免费开通开发者账号，创建应用，记下**用户名**与**应用名**。
2. 在后台生成一张测试卡密。
3. 打开示例文件，把顶部的 `USER_ID`、`APP_NAME`、`CARD` 换成你自己的值。
4. 运行，看到 `授权成功` 即接入完成。

> 示例中的账号、应用名、卡密均为占位符，请勿直接使用。

---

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

用平台 RSA 公钥（RSA-2048 / PKCS#1 v1.5 / SHA-256）验证 `rsa` 字段，Base64 解码后应为 256 字节。验签通过后再解析 `<业务数据>`，并核对响应中的 `n=` 与本次请求的 `_n` 一致、`|本机时间 - ts| <= 600`。

`sign=` 的 MD5 只是老客户端兼容字段，不能作为安全依据。

---

## 心跳与机器码

首次验证成功后，每 55 秒发一次心跳（同样的参数，但**不带** `_core` 与 `_lang`）。`python/example.py` 演示了后台心跳线程：失败后按 5 / 10 秒退避，连续 3 次失败退出程序；`csharp` 与 `php` 示例只演示一次验证与 RSA 验签，心跳逻辑可参照 Python 示例实现。

桌面端机器码建议用 CPU 序列号 + 磁盘卷序列号组合，移动端用 Android ID。**同一台设备每次生成的机器码必须一致**，否则会触发 `device_mismatch`。新版对接包使用 12 位大写 MAC + `MAC` 后缀的格式，例如 `A1B2C3D4E5F6MAC`；示例中统一用 MAC 演示，多网卡/虚拟网卡环境建议按对接包说明改用稳定硬件指纹。

---

## 常见问题

**卡密通是免费的吗？**
是。面向正规开发者永久免费，无功能限制、无卡密数量上限、API 不限制调用次数，不需要自建服务器。

**支持哪些编程语言？**
Python、C#、C++、Java、Go、PHP、JavaScript、易语言、按键精灵、Android 等，并提供完整 SDK 与示例。云端核心支持 10 种语言形态。

**需要自己搭建验证服务器吗？**
不需要。验证接口、卡密管理、设备绑定、心跳统计、数据看板都在平台上，注册即可使用。

**卡密能绑定设备吗？用户换电脑怎么办？**
支持一机一码。卡密首次激活时记录设备信息，换机后无法直接使用；原设备解绑后即可在新设备激活，解绑次数可由开发者在后台限制。

**通信过程会被抓包破解吗？**
请求与响应都支持 RSA-SHA256 非对称签名，签名原文绑定账号、应用、卡密、业务数据与时间戳，配合 nonce 与 120 秒防重放窗口。篡改或重放的请求会被拒绝。

**云端核心是什么？**
核心代码不随安装包分发，卡密验证通过后由服务端下发到内存执行，修改业务逻辑不需要重新打包发版。支持 Python、C#、C++、Java、Android、JS、Lua、PHP、WASM 等 10 种形态。

---

## 完整对接包

除最小示例外，平台提供完整对接包（含 Python 验证模块、原生组件、《给 AI 的任务书》）：

- 下载：[Releases · keyt-developer-kit-v1.0.zip](https://github.com/keyt-cn/keyt-demo/releases/download/v1.0/keyt-developer-kit-v1.0.zip)
- 在线查看：[开发者说明](docs/开发者说明.txt) · [给 AI 的任务书](docs/给AI的任务书.txt)

---

## English

Keyt.cn is a **free software licensing and card-key verification platform** for developers. A software checks its license against the Keyt.cn server at startup; only valid cards on bound devices get in.

- Free forever — unlimited license keys, unlimited API calls, no self-hosted server
- 7 card types (hour / day / week / month / quarter / year / lifetime), second-level expiry
- Device binding with remote unbind, configurable concurrent device limit
- Heartbeat keep-alive (55s), online counter, full activation logs
- RSA-SHA256 signed responses (RSA-2048 / PKCS#1 v1.5), nonce + 120s anti-replay window
- SDK examples for Python, C#, PHP, plus Java, C++, Go, JavaScript and more
- Cloud core delivery: business logic is never shipped in the installer

Docs: <https://www.keyt.cn/docs/>

---

## 相关链接

- 官网：<https://www.keyt.cn/>
- 开发者文档：<https://www.keyt.cn/docs/>
- 产品说明：<https://www.keyt.cn/about.php>
- 常见问题：<https://www.keyt.cn/blog/article/software-license-faq.html>

## 许可

MIT，见 [LICENSE](LICENSE)。
