# 自助解绑

用户换电脑、换设备时，不用找管理员，自己在客户端点「自助解绑」即可解除卡密的设备绑定，随后在新设备重新验证。

自助解绑是 `check.php` 的一个公开动作（`act=self_unbind`），不需要登录，但需要卡密 + 机器码 + 应用名，响应与验证接口共用同一套 RSA 签名。

## 一、请求

```text
GET https://www.keyt.cn/kami/<USER_ID>/check.php
    ?act=self_unbind
    &card=<卡密>
    &mac=<当前设备机器码>
    &app=<APP_NAME>
    &_t=<当前 Unix 秒>
    &_n=<本次 nonce>
X-Kami-SigVer: 2
```

- `card` / `mac` / `app` 必填；`_t`、`_n` 每次重新生成，`X-Kami-SigVer: 2` 必带。
- `mac` 用客户端当前设备的机器码（12 位大写十六进制 + `MAC`）；换新电脑时在新电脑上直接点自助解绑即可。
- 域名仍然只用白名单里的，必须 HTTPS。
- 请求频率遵守「一秒不超过 3 次」；失败不要连续猛点。

## 二、响应

与验证接口同一格式（`<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>`）：

```text
ok|解绑成功，免费解绑（今日第 1 次，每日免费 3 次），剩余约 23.5 小时|<ts>|...|rsa=...
ok|解绑成功，扣除 24 小时，剩余约 23.5 小时|<ts>|...|rsa=...
ok|解绑成功，不扣费，剩余约 23.5 小时|<ts>|...|rsa=...
ok|终身卡解绑成功，不扣费|<ts>|...|rsa=...
error|unbind_disabled|<ts>|...|rsa=...
error|今日自助解绑次数已达上限（1次），请明日再试|<ts>|...|rsa=...
```

客户端处理顺序：

1. 先按第一个 `|sign=` 切掉尾部，再从左侧最后一个 `|` 拆出 `data` 和 `ts`；
2. 用平台 RSA 公钥验签，原文 `USER_ID|APP_NAME|card|data|ts`（RSA-2048 / PKCS#1 v1.5 / SHA-256）；
3. 校验 `|本机时间 - ts| <= 600`，且 `data` 分段里有 `n=<本次 _n>`；
4. 验签通过后再按 `|` 拆分 `data`：
   - `parts[0] == "ok"` → 成功，提示文案取 `parts[1]`（不要把后面的 `n=...` 拼进文案）；
   - `parts[0] == "error"` → 失败，错误码/中文提示取 `parts[1]`。

> 成功响应是 `ok|解绑成功，...`，**不是** `ok|valid` / `ok|activate` / `ok|permanent`——判断第一段是否为 `ok` 即可，不要套用验证接口的分支，否则会把成功误判成失败。不要只看 HTTP 200 就提示成功。

## 三、错误码

| 错误码 / 文案 | 含义 | 建议提示 |
|---|---|---|
| `unbind_disabled` | 卡密未开启「自助解绑」开关 | 该卡密未开启自助解绑，请联系管理员在后台开启（附机器码） |
| `not_bound` | 卡密当前没有绑定设备 | 当前卡密没有绑定设备，无需解绑，请直接验证 |
| `not_activated` | 卡密尚未激活 | 卡密尚未激活，请先验证/激活后再解绑 |
| `card_not_found` | 卡密不存在 | 卡密不存在，请核对后重试 |
| `missing_params` | 卡密 / 机器码 / 应用名缺失 | 请求参数不完整，请检查卡密、机器码与应用名 |
| `app_not_found` | 应用不存在 | 应用不存在，请核对账号标识与应用名 |
| `config_error` | 应用配置缺失 | 应用配置缺失，请联系管理员 |
| `已过期` | 卡密已过期 | 卡密已过期，无法解绑 |
| `今日自助解绑次数已达上限（N次），请明日再试` | 超过当天自助解绑次数 | 原样展示 |
| `剩余时长不足 N 小时，无法解绑` | 扣费后剩余时长不足 | 原样展示 |

中文提示直接原样展示即可；网络失败、验签失败、时间窗失败按普通失败处理，不能提示解绑成功。

## 四、后台配置（开发者）

自助解绑是否生效、怎么扣费，由开发者后台决定：

1. **卡密级开关**：每张卡密有独立的「自助解绑」开关。批量生成卡密时勾选「允许用户自助解绑」，或在卡密列表里单个/批量开启「自助解绑」。**默认不勾选**——未开启的卡密调用会返回 `unbind_disabled`。
2. **自助解绑扣费设置**：
   - 扣费开关与扣费时长（默认开启、24 小时）：开启后每次成功解绑扣除一定卡密时长；
   - 每日免费解绑次数（每张卡密，默认 0）：当天前 N 次成功解绑不扣时长，超过后每次扣「扣费时长」，次日 0 点重置；
   - 每日自助解绑次数（每张卡密，默认 1 次）：超过上限返回「今日自助解绑次数已达上限」，次日 0 点重置；
   - 用户自助解绑与管理员解绑共用同一张卡密当天的解绑次数；终身卡不扣时长。

客户端不要自己计算扣费或剩余时间，直接展示服务端返回的文案。

## 五、UI 建议

- 验证窗口提供明显的「自助解绑」按钮；验证返回 `device_mismatch` 时，提示用户点「自助解绑」或联系管理员，而不是只报错。
- 点击后先二次确认：「确定解绑当前卡密？解绑后可在其他设备重新验证；是否扣除时长/次数由管理员后台设置决定。」
- 请求期间禁用按钮防重复点击；成功后弹窗展示服务端返回的完整文案，并提示可重新验证。
- 解绑成功不要缓存「已解绑」状态，重新进入走正常验证流程。

## 六、示例

- Python：[examples/python/self_unbind.py](../examples/python/self_unbind.py)（需与 `verify.py` 同目录）
- JavaScript：[examples/js/self_unbind.mjs](../examples/js/self_unbind.mjs)
- Go：[examples/go/self_unbind/main.go](../examples/go/self_unbind/main.go)（`cd examples/go && go run ./self_unbind`）
- Java：[examples/java/SelfUnbind.java](../examples/java/SelfUnbind.java)
- C#：[examples/csharp/SelfUnbind.cs](../examples/csharp/SelfUnbind.cs)（`dotnet run -- unbind`）
- PHP：[examples/php/self_unbind.php](../examples/php/self_unbind.php)
- Lua：[examples/lua/self_unbind.lua](../examples/lua/self_unbind.lua)
- C++：[examples/cpp/verify.cpp](../examples/cpp/verify.cpp)（加 `--unbind` 参数运行）
