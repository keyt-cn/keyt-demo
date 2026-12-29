# 签名与验签

验证接口返回 `ok` 并不等于「可信」。客户端要确认的是两件事：**内容没被改**，以及**这确实是服务器说的**。这两件事需要的密码学不一样，所以成熟的实现会挂两层签名。

## 一、两层的分工

| 层 | 算法 | 防什么 | 攻击者绕过需要 |
|---|---|---|---|
| 第一层 | MD5 | 内容被篡改（改到期时间、改设备号） | 重算一次摘要即可，**防不住** |
| 第二层 | RSA-2048 / SHA-256 | 伪造来源（自己造一个 OK） | 服务端私钥，**防得住** |

所以 `sign=` 的 MD5 只是老客户端兼容字段，**不能作为安全依据**。真正的凭据是 `rsa=`。

## 二、签名原文：五段，只用值

```
USER_ID|APP_NAME|card|data|ts
```

四个容易错的地方：

1. **只用值，不要字段名。** 写成 `uid=xxx&app=yyy` 是错的。
2. **顺序固定。** `app` 和 `card` 换个位置，结果完全不同——两个都是字符串，肉眼看不出，最难查。
3. **`data` 是完整业务串，不是 `ok`。** 真实响应里 `data` 自身含竖线（如 `ok|valid|30|43200|n=3f9a...`、`error|card_not_found|n=...`），必须整段参与签名原文；只取 `ok` 必验签失败。
4. **编码统一 UTF-8。** 中文应用名在两端必须同一种编码。

`card` 参与签名这件事很关键：它把「这张卡」和「这次响应」绑在一起，拿另一张卡的响来重放会对不上。

## 三、填充方式必须是 PKCS#1 v1.5

PSS 和 PKCS#1 v1.5 的签名值互不兼容。文档写的是 v1.5，用 PSS 会失败，而且报错通常只说「验签失败」。

```python
padding.PKCS1v15()      # 正确
padding.PSS(...)        # 错误
```

Java 里是 `"SHA256withRSA"`（对应 PKCS#1 v1.5），`"SHA256withRSA/PSS"` 是错的。
C# 里是 `RSA.SignatureAlgorithm` 默认配合 `RSASignaturePadding.Pkcs1`。

## 四、公钥的完整性与长度

- Base64 解码后应为 **256 字节**（RSA-2048）。不是 256 说明公钥或数据有问题。
- 公钥可以随客户端分发，泄露无害。**真正的风险是有人把公钥换成自己的、再自己签一个「永久有效」**。防这一点的做法是把公钥的 SHA-256 写死在代码另一处，启动时比对。

```python
_PUBKEY_SHA256 = "9f2c..."      # 写死的哈希
if hashlib.sha256(PUBKEY_PEM).hexdigest() != _PUBKEY_SHA256:
    sys.exit("程序被修改，请重新下载")
```

这不是万能的（改代码的人可以连哈希一起改），但把「改一个文件」抬到了「改代码 + 重打包」。

## 五、时间窗与防重放

签名能证明「这是服务器签的」，但证明不了「这是刚签的」。录下三个月前一条合法响应，今天重放，签名照样有效。

所以还要两道：

1. **时间窗**：客户端核对 `|本机时间 − ts| ≤ 600` 秒，超过判失败。
2. **nonce**：请求带 `_n`（8–64 位随机），服务端在响应里回带；客户端核对两者一致。每次请求必须换新值。

第一道有个副作用：**用户电脑时间不准会导致验证失败**。这是「我什么都没改，突然验证不过」的最常见原因。正确处理是给出可辨认的提示，而不是放宽窗口：

```python
if abs(server_ts - local_ts) > 600:
    show("系统时间与服务器相差过大，请校准时间后重试")
```

## 六、验证顺序

响应结构：`<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>`，其中 `<data>` 本身也可能含竖线。

```
收到响应
  ├─ 找 |sign=，左边记为 head；head 最后一个 | 的右边是 ts，左边全部是 data
  │    （找不到 |sign= 或 ts 非数字 → 直接失败）
  ├─ 从 |sign= 右侧尾部段中取出 rsa=（缺失 → 失败）
  ├─ Base64 解码 rsa（不是 256 字节 → 失败）
  ├─ 用公钥验 USER_ID|APP_NAME|card|data|ts 的 RSA-SHA256/PKCS1v15（失败 → 失败）
  ├─ 检查 |now - ts| ≤ 600（超窗 → 失败）
  ├─ 把 data 按 | 分段，检查其中一段等于 n=<本次 _n>（不一致 → 失败）
  └─ 全部通过 → 才按 | 分段解析 data（第一段 ok 或 error）
```

**最后一步才解析 `data`。** 反过来等于信任任何能返回这串文本的东西。

## 七、自己实现一套的最小结构

不看具体平台，任何「客户端要能信任服务端结论」的系统都需要四件：

1. 内容摘要（MD5/SHA-256）—— 防篡改
2. 非对称签名（RSA/ECDSA）—— 防伪造
3. 时间戳 + 时间窗 —— 防重放
4. 随机数 —— 进一步防重放

少任何一件，其余都会打折扣：只有 1 和 2，录包重放能过；只有 2 和 3，改 `data` 不会被发现（如果只签 `ok` 不签 `data`）。

第 4 件最容易被省，省掉之后同一请求在时间窗内可以无限重发。

## 八、完整可运行代码

见 [examples/python/verify.py](../examples/python/verify.py)（含验签与四个失败分支）、[examples/csharp/Verify.cs](../examples/csharp/Verify.cs)、[examples/js/verify.mjs](../examples/js/verify.mjs)、[examples/php/verify.php](../examples/php/verify.php)、[examples/java/Verify.java](../examples/java/Verify.java)、[examples/go/verify/main.go](../examples/go/verify/main.go)、[examples/lua/verify.lua](../examples/lua/verify.lua)。