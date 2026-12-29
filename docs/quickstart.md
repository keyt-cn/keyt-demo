# 快速开始：10 分钟完成第一次验证

这篇按实际操作顺序写。从注册到第一次验证成功，正常情况 10 分钟走完；走不通的话，先看最后一节「最容易卡住的三处」。

> 本文示例以 Python 为准。其它语言的示例在 `examples/` 目录，流程完全一样。

## 第 1 步：注册并创建应用

1. 打开 <https://www.keyt.cn/> 注册账号（1 分钟）。
2. 进后台创建一个应用。**应用名建议直接用你的程序名**，比如 `batch-rename-tool`。
3. 记下后台给你的**账号标识**（`USER_ID`）——接口路径里要用。

> 应用名会参与签名原文 `USER_ID|APP_NAME|card|data|ts`，**定下后不要改**。改了之后所有已发出的客户端都会验签失败。

## 第 2 步：生成一张测试卡

后台生成一张 **1 小时卡**，用来测到期逻辑。测完可以删。

这里能看到 7 种卡型：小时、天、周、月、季、年、终身，秒级精度。

**注意：计时起点是用户首次激活那一刻，不是发卡时刻。** 生成出来不会自动开始倒计时——测试到期逻辑时要先激活一次再等。

记下卡密，下一步要用。

## 第 3 步：拿到机器码

后台有机器码工具，或者用这一行代码：

```python
import uuid
mac = uuid.UUID(int=uuid.getnode()).hex[-12:].upper() + "MAC"
print(mac)   # A1B2C3D4E5F6MAC
```

**格式是「12 位大写十六进制 + MAC 后缀」**，漏掉后缀是最常见的第一次失败，表现为 `device_mismatch`。

## 第 4 步：发第一次请求

```python
import time, uuid, urllib.request, urllib.parse

USER_ID  = "你的账号标识"
APP_NAME = "你的应用名"
CARD     = "测试卡密"
MAC      = "A1B2C3D4E5F6MAC"

ts  = time.strftime("%Y%m%d%H%M%S")
_t  = str(int(time.time()))
_n  = uuid.uuid4().hex

q = urllib.parse.urlencode({
    "card": CARD, "mac": MAC, "app": APP_NAME,
    "heart": "1", "t": ts, "_t": _t, "_n": _n,
})
url = f"https://www.keyt.cn/kami/{USER_ID}/check.php?{q}"
req = urllib.request.Request(url, headers={"X-Kami-SigVer": "2"})
body = urllib.request.urlopen(req, timeout=8).read().decode("utf-8")
print(body)
```

**请求头 `X-Kami-SigVer: 2` 不能漏**——漏了会走旧签名逻辑，客户端验签必然失败，而服务端只报「验签失败」，不告诉你为什么。

## 第 5 步：看清响应

返回是一行竖线分隔的文本：

```
ok|1735000000|sign=3f2a...|alg=RS256|rsa=Base64...
```

拆开：

| 段 | 含义 |
|---|---|
| `ok` | 业务态。失败时是 `error\|<错误码>` |
| `1735000000` | 服务端时间戳（`ts`） |
| `sign=...` | MD5，老客户端兼容字段 |
| `alg=RS256` | 签名算法标识 |
| `rsa=...` | Base64 的 RSA 签名，解码后 256 字节 |

## 第 6 步：验签

签名原文固定五段、只用值不用字段名：

```
USER_ID|APP_NAME|card|data|ts
```

其中 `data` 是响应第一段（`ok` 或 `error|xxx`）。

```python
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

raw = f"{USER_ID}|{APP_NAME}|{CARD}|{data}|{ts}".encode("utf-8")
public_key.verify(
    base64.b64decode(rsa_b64), raw,
    padding.PKCS1v15(),          # 不是 PSS
    hashes.SHA256()
)
```

**先验签，再解析 `data`。** 反过来等于信任任何能返回这串文本的东西。

再核对时间：`abs(本机时间 - int(ts)) <= 600`，超过 600 秒判失败。

## 第 7 步：确认通过

验签通过、时间窗通过、`data` 为 `ok`，就算接入完成。

建议接下来补三件事（都在同一轮里交给 AI 就行）：

1. **心跳**：55 秒一次，见 [心跳与租约](heartbeat.md)
2. **错误码提示**：把失败原因分开提示，见 [错误码](error-codes.md)
3. **云端核心**（可选）：把核心逻辑移出安装包，见 [云端核心下发](cloud-core.md)

## 最容易卡住的三处

**第一处：机器码漏 `MAC` 后缀。** 报 `device_mismatch`，看起来很像是绑定关系错了，实际是格式错了。

**第二处：请求头 `X-Kami-SigVer: 2` 漏了。** 不报「缺请求头」，只报验签失败，最难查。

**第三处：签名原文的段数和顺序。** 五段、只用值、顺序固定，`app` 和 `card` 换个位置永远验不过。

这三处逐字对一遍，第一次接入基本不会卡超过 10 分钟。

## 关于时间的说明

- 注册账号：1 分钟
- 把对接包和项目源码一起交给 AI，一次接完（验证 + 验签 + 心跳 + 错误码 + 云下发 + 服务端算法）：10 分钟左右
- 后台配置应用、生成卡：2 分钟
- 打包（Nuitka / PyInstaller）+ 真机测试：另外算