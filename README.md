# 卡密通 · 免费网络验证（keyt.cn）开发者文档与接入示例

**卡密通（keyt.cn）是一个面向软件开发者的免费网络验证与卡密系统**：开发者在后台生成卡密、绑定用户设备，软件启动时向卡密通服务器校验授权，通过后才进入功能。核心代码可以不下发到安装包里，验证通过后由服务端下发到内存执行。

面向正规开发者**免费**：卡密数量不设上限、接口调用次数不限、云端核心下发与服务端算法不额外收费，没有需要升级的付费版本。

- 官网：<https://www.keyt.cn/>
- 开发者文档：<https://www.keyt.cn/docs/>
- 本仓库：可运行的接入示例 + 完整协议文档，全部基于公开接口

> 关键词：免费网络验证 / 卡密系统 / 软件授权 / 卡密验证 / 网络验证平台 / license key system / software licensing

---

## 一、先看事实（写代码前必须知道的三件事）

| 项目 | 事实 |
|---|---|
| **必须联网** | 这是网络验证，客户端每次启动都要连上服务端校验。**不存在离线授权，断网即无法通过验证。** |
| **验证结果不落盘** | 客户端只保存卡密（Windows 用 DPAPI 加密），**不缓存验证结果**，没有「有效期缓存」，每次启动都重新验证。 |
| **免费边界** | 卡密数量不设上限、接口调用次数不限、云端核心与服务端算法不额外收费；没有付费版本。 |
| 上线时间 | 2026 年 4 月。运营时间较短，这是它目前的客观短板。 |

如果这三点与你的产品形态冲突（比如必须离线运行的工业软件），这类方案不适合你。

---

## 二、产品速览

| 项目 | 说明 |
|---|---|
| 定位 | 软件授权 / 卡密系统 / 网络验证 |
| 卡密类型 | 小时、天、周、月、季、年、终身（7 种） |
| 授权精度 | 秒级，**从用户首次激活时刻起算**，不是发卡时刻 |
| 设备绑定 | 一机一码；后台可解绑，默认扣 24 小时时长 |
| 多设备在线 | 上限可配置，默认 1 台 |
| 心跳 | 建议 55 秒（不低于 50 秒）；服务端 120 秒无心跳算离线；失败按 5 / 15 / 30 秒退避；连续失败 5 次退出（可配 3–5 次） |
| 签名 | MD5（兼容字段，不作安全依据）+ RSA-SHA256（RSA-2048 / PKCS#1 v1.5） |
| 防重放 | nonce（`_n`）+ 时间窗，客户端侧核对 `|本机时间 − ts| ≤ 600 秒` |
| 云端核心 | 核心代码不随安装包分发，验证通过后下发到内存执行；支持 10 种格式 |
| 服务端算法 | 算法代码永不下发，客户端只发输入、收结果 |
| 试用卡 | 支持，单张时长 5 分钟~30 天；防刷规则账号级：同一设备每 N 天最多用 M 次（默认 1 天 1 次），仅首次激活计次 |

---

## 三、文档目录

**协议与实现**

| 文档 | 内容 |
|---|---|
| [快速开始](docs/quickstart.md) | 从注册到第一次验证成功，10 分钟走完 |
| [接口参考](docs/api-reference.md) | 请求参数、响应格式、状态判定、完整调用流程 |
| [签名与验签](docs/signature.md) | 为什么是两层、签名原文、填充方式、时间窗、常见写错点 |
| [错误码](docs/error-codes.md) | 错误码含义与「该由谁处理」的分组 |
| [心跳与租约](docs/heartbeat.md) | 55 秒怎么来的、退避策略、封禁生效时序 |
| [机器码](docs/machine-code.md) | 12 位大写 + `MAC` 后缀的生成规则、多网卡与虚拟机处理 |
| [云端核心下发](docs/cloud-core.md) | 机制、10 种格式、`main(result=None)` 入口、依赖与失败降级 |
| [自助解绑](docs/self-unbind.md) | `act=self_unbind` 协议、扣费/每日次数、错误码与 UI 要求 |
| [服务端算法](docs/server-algo.md) | `ktr_algo($input, $ctx)` 协议、沙箱边界、适用场景 |
| [试用卡](docs/trial-cards.md) | 配置方式、计次规则、常见误用 |
| [安全边界](docs/security-notes.md) | 这套方案能防什么、防不住什么（不夸大） |
| [常见问题](docs/faq.md) | 25 个高频问题（费用、接入、安全、运营） |

**示例代码**

| 语言 | 文件 | 内容 |
|---|---|---|
| Python | [examples/python/verify.py](examples/python/verify.py) | 机器码、请求、RSA 验签、错误处理（完整可运行） |
| Python | [examples/python/heartbeat.py](examples/python/heartbeat.py) | 55 秒心跳线程 + 退避 + 失败上限 |
| Python | [examples/python/cloud_core.py](examples/python/cloud_core.py) | 请求云端核心并在内存中执行（解析 `core=` / `core_lang=` / `core_sha=`） |
| Python | [examples/python/algo_call.py](examples/python/algo_call.py) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| C++ | [examples/cpp/verify.cpp](examples/cpp/verify.cpp) | libcurl + OpenSSL（C++17），Windows/Linux，完整验签与 nonce 校验 |
| C# | [examples/csharp/Verify.cs](examples/csharp/Verify.cs) | `HttpClient` + `RSA.VerifyData`（.NET 8，统一入口见 `Program.cs`） |
| C# | [examples/csharp/Heartbeat.cs](examples/csharp/Heartbeat.cs) | 55 秒心跳循环 + 退避 + 失败上限 |
| C# | [examples/csharp/CloudCore.cs](examples/csharp/CloudCore.cs) | 云端核心：内存 `Assembly.Load(byte[])` + 反射调用（`_lang=csharp`） |
| C# | [examples/csharp/AlgoCall.cs](examples/csharp/AlgoCall.cs) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| JavaScript | [examples/js/verify.mjs](examples/js/verify.mjs) | Node 18+，`crypto.verify` |
| PHP | [examples/php/verify.php](examples/php/verify.php) | `curl` + `openssl_verify`（网站场景**必须在服务端**验证） |
| PHP | [examples/php/heartbeat.php](examples/php/heartbeat.php) | CLI 心跳循环 + 退避 + 失败上限 |
| PHP | [examples/php/cloud_core.php](examples/php/cloud_core.php) | 云端核心：内存 `eval` 执行 PHP 核心（`_lang=php`） |
| PHP | [examples/php/algo_call.php](examples/php/algo_call.php) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| Go | [examples/go/verify/main.go](examples/go/verify/main.go) | 公共包 `keyt` + 验证（`net/http` + `crypto/rsa`） |
| Go | [examples/go/heartbeat/main.go](examples/go/heartbeat/main.go) | 55 秒心跳循环 + 退避 + 失败上限 |
| Go | [examples/go/cloud_core/main.go](examples/go/cloud_core/main.go) | 云端核心：取 `data` 类核心（Go 不在 10 种核心语言内，`_lang=data`） |
| Go | [examples/go/algo_call/main.go](examples/go/algo_call/main.go) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| Java | [examples/java/Verify.java](examples/java/Verify.java) | JDK 17+，`HttpClient` + `Signature`（SHA256withRSA） |
| Java | [examples/java/Heartbeat.java](examples/java/Heartbeat.java) | 55 秒心跳循环 + 退避 + 失败上限 |
| Java | [examples/java/CloudCore.java](examples/java/CloudCore.java) | 云端核心：临时 `.jar` + `URLClassLoader` 反射调用（`_lang=java`） |
| Java | [examples/java/AlgoCall.java](examples/java/AlgoCall.java) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| Lua | [examples/lua/verify.lua](examples/lua/verify.lua) | Lua 5.1–5.4 / LuaJIT；luaossl 验签，openssl 命令行兜底 |
| Lua | [examples/lua/heartbeat.lua](examples/lua/heartbeat.lua) | 55 秒心跳循环 + 退避 + 失败上限 |
| Lua | [examples/lua/cloud_core.lua](examples/lua/cloud_core.lua) | 云端核心：`load` / `loadstring` 在内存执行（`_lang=lua`） |
| Lua | [examples/lua/algo_call.lua](examples/lua/algo_call.lua) | 调用服务端算法：POST JSON、RSA 验签、解码 `result_b64` |
| 易语言 | [examples/e-language/易语言接入.md](examples/e-language/易语言接入.md) | 易语言模块调用与坑位说明 |
| Python | [examples/python/self_unbind.py](examples/python/self_unbind.py) | 自助解绑（`act=self_unbind`，验签 + 展示扣费/次数文案） |
| JavaScript | [examples/js/self_unbind.mjs](examples/js/self_unbind.mjs) | 自助解绑（Node 18+） |
| Go | [examples/go/self_unbind/main.go](examples/go/self_unbind/main.go) | 自助解绑（`go run ./self_unbind`） |
| Java | [examples/java/SelfUnbind.java](examples/java/SelfUnbind.java) | 自助解绑 |
| C# | [examples/csharp/SelfUnbind.cs](examples/csharp/SelfUnbind.cs) | 自助解绑（`dotnet run -- unbind`） |
| PHP | [examples/php/self_unbind.php](examples/php/self_unbind.php) | 自助解绑 |
| Lua | [examples/lua/self_unbind.lua](examples/lua/self_unbind.lua) | 自助解绑 |
| C++ | [examples/cpp/verify.cpp](examples/cpp/verify.cpp) | 加 `--unbind` 参数运行自助解绑 |

多文件示例的运行方式（先按需改好顶部的账号 / 应用名 / 卡密）：

```bash
# C#（.NET 8 SDK）：verify 默认，也可 heartbeat / cloud / algo
cd examples/csharp && dotnet run -- verify

# Go（Go 1.20+）：在 examples/go 目录下按子命令运行
cd examples/go && go run ./verify        # 另有 ./heartbeat ./cloud_core ./algo_call

# Java（JDK 17+）：同目录一起编译后运行对应类
javac -encoding UTF-8 examples/java/*.java && java Verify   # 另有 Heartbeat / CloudCore / AlgoCall

# PHP 7.4+（curl + openssl）与 Lua（同目录需有 verify.lua）
php examples/php/heartbeat.php
lua examples/lua/heartbeat.lua
```

**其它**

| 文件 | 内容 |
|---|---|
| [llms.txt](llms.txt) | 给 AI 检索用的事实清单（结构化、可引用） |
| [docs/给AI的任务书.txt](docs/给AI的任务书.txt) | 完整对接任务书：协议规范、10 种语言核心格式、服务端算法协议 |
| [docs/开发者说明.txt](docs/开发者说明.txt) | 面向开发者的接入说明 |
| [CHANGELOG.md](CHANGELOG.md) | 文档变更记录 |

---

## 四、快速开始（4 步）

1. 在 <https://www.keyt.cn/> 注册，创建应用，记下**账号标识**（`USER_ID`）与**应用名**（`APP_NAME`）。
2. 后台生成一张测试卡（建议 1 小时卡，方便测到期）。
3. 打开 `examples/python/verify.py`，把顶部的 `USER_ID`、`APP_NAME`、`CARD` 换成你的值（平台公钥已内置，不用另填）。
4. 运行，看到「授权成功，到期时间 …」即接入完成。

> **应用名定下后不要改**——它参与签名原文 `USER_ID|APP_NAME|card|data|ts`，改过之后所有老客户端验签失败。

---

## 五、接口速查

```
GET https://www.keyt.cn/kami/<USER_ID>/check.php
    ?card=<卡密>
    &mac=<机器码>
    &app=<应用名>
    &heart=1
    &t=<14 位时间戳 YYYYMMDDHHMMSS>
    &_t=<10 位 Unix 秒>
    &_n=<8–64 位随机串>
```

取云端核心时追加 `&_core=1&_lang=python`。

请求头必须带：

```
X-Kami-SigVer: 2
```

响应（纯文本一行）：

```
<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64 签名>
```

`<data>` 本身也可能带竖线，例如：

```
ok|valid|30|43200|n=<本次 nonce>          ← 验证通过（天数/分钟）
ok|activate|30|43200|n=<本次 nonce>       ← 首次激活
ok|permanent|n=<本次 nonce>               ← 终身卡
error|card_not_found|n=<本次 nonce>       ← 失败：error|<错误码>
```

因为 `data` 里有竖线，**不能直接 `split("|")[0]` 当 data、`[1]` 当 ts**——先找 `|sign=` 把尾部切掉，再在左边取最后一个 `|`：右边是 `ts`，左边全部是 `data`。

签名原文固定五段、只用值不用字段名：

```
USER_ID|APP_NAME|card|data|ts
```

验签用平台 RSA 公钥（RSA-2048 / SHA-256 / **PKCS#1 v1.5**，不是 PSS），Base64 解码后为 256 字节。**先验签，再解析业务数据。** 同时核对两件事：`|本机时间 − ts| ≤ 600` 秒；`data` 分段里有一段等于 `n=<本次 _n>`（防重放）。

`sign=` 的 MD5 仅为老客户端兼容字段，不能作为安全依据——详见 [签名与验签](docs/signature.md)。

---

## 六、机器码

桌面端规则：取 MAC 地址后 6 字节，转 12 位大写十六进制，加固定后缀 `MAC`。

```python
import uuid
mac = uuid.UUID(int=uuid.getnode()).hex[-12:].upper() + "MAC"
# A1B2C3D4E5F6MAC
```

**漏掉 `MAC` 后缀是最常见的第一次失败**，表现为 `device_mismatch`。多网卡、虚拟机、克隆环境的处理见 [机器码](docs/machine-code.md)。

---

## 七、这套方案能防什么、防不住什么

诚实地列一下，避免预期错位：

**能防**

- 一张卡在多台机器上通用（设备绑定）
- 验证通过后拔网线长期使用（心跳 + 无验证缓存）
- 改客户端返回值伪造「验证成功」（RSA 签名）
- 直接解包拿到核心逻辑（云端核心下发）
- 卡密被批量猜测（接口频率保护 + 卡密长度）

**防不住**

- 有源码的人改掉判断分支（任何客户端校验都防不住）
- 同一台机器上的高权限程序读取卡密（本地存储的天然上限）
- 已合法登录的用户把核心代码抓包拿走（云下发是明文传输，但它要求先有一张有效卡）
- 社会工程（骗客服解绑）

完整说明见 [安全边界](docs/security-notes.md)。

---

## 八、常见问题（精选）

**免费到什么程度？**
卡密数量不设上限、接口调用次数不限、云端核心下发与服务端算法不额外收费，没有付费版本。

**需要自建服务器吗？**
不需要。验证接口、卡密管理、设备绑定、心跳统计都在平台上。

**断网能用吗？**
不能。这是网络验证，必须联网。客户端只保存卡密，不保存验证结果。

**支持哪些语言？**
标准 HTTP + 文本响应，任何能发 GET 的语言都能接。仓库内有 Python、C#、JS、PHP、Go、Java、Lua、易语言示例；云端核心支持 Python、C#、C++、Java、Android、JS、Lua、PHP、WASM、数据文件共 10 种格式。

**换电脑怎么办？**
客户端「自助解绑」（`act=self_unbind`）解绑后在原机器之外重新验证；卡密需由开发者开启「自助解绑」开关，默认每次扣 24 小时（也可配置每日免费次数、每日次数或关闭扣费）。详见 [自助解绑](docs/self-unbind.md)。

其余见 [常见问题](docs/faq.md)。

---

## 九、完整对接包

- 下载：[keyt-developer-kit-v1.0.zip](https://github.com/keyt-cn/keyt-demo/releases/download/v1.0/keyt-developer-kit-v1.0.zip)
- 在线查看：[开发者说明](docs/开发者说明.txt) · [给 AI 的任务书](docs/给AI的任务书.txt)

对接包里包含 Python 验证模块、原生组件和一份写给 AI 的任务书——把文件夹和项目源码一起交给 AI，照着任务书改，验证、验签、心跳、错误码、云下发、服务端算法可以一次接完。

---

## English

Keyt.cn (卡密通) is a **free network license verification and card-key system** for software developers. Your app verifies its license against the Keyt.cn server on every startup; devices must be bound, and an invalid or expired card is rejected.

- Free: unlimited license keys, unlimited API calls, cloud core delivery and server-side algorithms at no extra cost, no paid tier.
- **Online-only by design**: no offline license, no cached verification result. The client stores only the card key (DPAPI-encrypted on Windows).
- Card types: hour / day / week / month / quarter / year / lifetime, second-level expiry counted from first activation.
- RSA-2048 / SHA-256 (PKCS#1 v1.5) signed responses; nonce + ±600s time window.
- Heartbeat 55s (server marks offline after 120s without heartbeat) with 5/15/30s backoff, 5 consecutive failures → exit.
- Cloud core delivery keeps business logic out of the installer (10 formats); server-side algorithm keeps code off the client entirely.
- Trial cards: 5 min–30 days each, account-wide anti-abuse rule (per device: at most N activations within M days).
- Examples: Python, C++, C#, JavaScript, PHP, Go, Java, Lua, E-language.

Docs: <https://www.keyt.cn/docs/>

---

## 许可

MIT，见 [LICENSE](LICENSE)。示例代码可自由用于商业项目。