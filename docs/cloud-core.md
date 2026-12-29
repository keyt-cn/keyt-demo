# 云端核心下发

「把最核心的那段代码从安装包里搬到服务器，验证通过后再发下来在内存里跑」——这句话听起来简单，真做时会撞上一串具体问题：明文下发算不算漏洞？核心依赖第三方库怎么办？取不到核心时程序该怎样？

## 一、机制：不是独立接口，是验证的一个可选行为

请求时带上标记，响应里除了验证结果，额外带回核心：

```
GET https://www.keyt.cn/kami/<USER_ID>/check.php
    ?card=<卡密>&mac=<机器码>&app=<应用名>
    &heart=1&_core=1&_lang=python
    &t=<14 位>&_t=<10 位>&_n=<随机串>
```

- `_core=1`：请求核心
- `_lang=python`：要哪种格式
- 其余同普通验证

客户端收到后**不写磁盘**，在内存里加载执行。

## 二、10 种格式

`python` / `csharp` / `cpp` / `java` / `android` / `js` / `lua` / `php` / `wasm` / `data`（数据文件：词库、规则表）。

后台入口：`/kami/<账号>/core_upload.php`。

**核心在响应里长什么样（客户端怎么取）**

验证成功的响应 `data` 形如：

```
ok|valid|30|43200|n=<nonce>|core=<Base64 核心内容>
```

非 python 语言还会追加：

```
...|core=<Base64>|core_lang=cpp|core_sha=<解码后原始字节的 SHA-256 hex>
```

- `core=`：核心内容 Base64。Python 解码后是 UTF-8 源码；其它语言按后台/对接包约定。
- `core_lang=`：实际下发的语言，客户端要核对与请求的 `_lang` 一致。
- `core_sha=`：对 `core` 解码后的**原始字节**做 SHA-256，客户端解码后比对。
- 响应里**没有 `core=`**：说明该应用未上传对应语言的核心（或本次下发被限流跳过）。这仍是一次**验证成功**的响应，客户端必须按「取不到核心」显式降级，不能当成验证失败，也不能静默跳过核心。

**核心下发的限制**

- 只有验证成功的响应才附带核心（错误响应、`offline`/`self_unbind` 等其它 act 不会带）；
- 同一卡密 **60 秒内最多下发 10 次**，超出时本次响应不含核心但仍返回验证成功；
- 后台上传限制：单文件 **10MB**、单应用各语言合计 **30MB**、单账号合计 **200MB**。

**解析顺序**：先验 RSA 签名、时间窗并核对 `n=`，再把 `data` 按 `|` 分段找 `core=`，Base64 解码（非 python 同时核对 `core_lang`、`core_sha`）后使用。可运行示例见 [examples/python/cloud_core.py](../examples/python/cloud_core.py)。其它语言的核心下发与加载示例：

- C#：[examples/csharp/CloudCore.cs](../examples/csharp/CloudCore.cs)（`Assembly.Load(byte[])` + 反射调用，不落盘）
- Java：[examples/java/CloudCore.java](../examples/java/CloudCore.java)（临时 `.jar` + `URLClassLoader`，用完即删）
- PHP：[examples/php/cloud_core.php](../examples/php/cloud_core.php)（`core` 校验后在内存 `eval`，不落盘）
- Lua：[examples/lua/cloud_core.lua](../examples/lua/cloud_core.lua)（`load` / `loadstring` 在内存执行）
- Go：[examples/go/cloud_core/main.go](../examples/go/cloud_core/main.go)（Go 不在 10 种核心语言内，取 `_lang=data` 的 JSON/文本核心；算法逻辑用服务端算法）

## 三、Python 入口为什么固定成 `main(result=None)`

```python
def main(result=None):
    # 核心逻辑
    ...
```

三个好处：

1. 客户端不需要知道内部结构，取回来找 `main` 调用即可
2. 验证结果能传进去（临近到期时降级功能这类分支要用）
3. 打包时能精确排除——主程序里 `core_app.py` 是占位，Nuitka 用 `--nofollow-import-to=core_app` 把真核心排除

客户端加载：

```python
import types

def load_core(src, result):
    mod = types.ModuleType("core_app")     # 造空模块，不落盘
    mod.__dict__["__builtins__"] = __builtins__
    exec(compile(src, "<core>", "exec"), mod.__dict__)
    return mod.main(result)
```

三个细节：用 `compile` + `exec` 而不是写文件再 import（写文件就落盘了）；模块名固定 `core_app` 让相对导入能工作；`__builtins__` 要显式给，否则核心里的 `print`、`len` 找不到。

## 四、明文下发算不算漏洞

诚实回答：**算一个弱点，但不致命。**

抓包能看到核心源码是事实。但攻击者需要的条件是：

| 攻击方式 | 需要什么 | 被什么挡住 |
|---|---|---|
| 抓自己机器的包 | 一张能用的卡密 | 卡密要买 |
| 抓别人的包 | 中间人位置或对方机器权限 | HTTPS |
| 改了包再跑 | 能改客户端代码 | 客户端完整性自检 |

也就是说，**拿到核心的前提是先成为一个合法用户**。这比「下载安装包就能解出源码」门槛高得多。

如果这个暴露程度不能接受，还有下一层：[服务端算法](server-algo.md)——代码根本不下发。

## 五、依赖问题

核心写了 `import pandas`，而包里没有 pandas，`exec` 会直接抛 `ModuleNotFoundError`。

**方案 A（推荐）：依赖留在包里，只搬逻辑。** 打包时只排除 `core_app`，不排除 pandas。云下发解决的是「代码被抄」，不是「包变小」。

**方案 B：核心只用标准库。** 适合纯计算类核心（数学、加密、格式转换）。

**方案 C：依赖也下发。** 可行但复杂，要处理不同平台的二进制差异，不建议。

选择标准：核心逻辑是不是「一段纯计算」？是，B 最干净；不是，A 最省事。

## 六、取不到核心时怎么降级

网络会断、服务端会重启、核心文件可能被误删。必须显式降级，不能静默跳过。

**策略一：直接退出**（核心就是全部功能）

```python
if not core_src:
    show("无法加载程序核心，请检查网络后重试")
    sys.exit(1)
```

**策略二：受限模式**（核心只是一部分功能）

```python
if not core_src:
    show("网络异常，当前为只读模式（部分功能不可用）")
    core = None
```

**策略三：退避重试后退出**（最推荐）

```python
for i in range(3):
    src = fetch_core()
    if src: break
    time.sleep((2, 5, 10)[i])
else:
    show("核心加载失败，请稍后重试")
    sys.exit(1)
```

**核心原则：降级必须显式。** 不能「取不到就跳过这段继续跑」——那等于给了一个「断网即可绕过核心」的后门。

## 七、能不能缓存

只能存内存，进程退出就没了：

```python
_core_cache = None
def get_core(result):
    global _core_cache
    if _core_cache is None:
        _core_cache = fetch_core()
    return _core_cache
```

不能写磁盘（写就失去意义）；不能跨进程共享（那要落盘）；长驻程序建议每 12 小时重取一次，让服务端能更新核心。

## 八、版本管理与性能

核心更新不用重新发包，这是相对传统打包的最大优势。带来一个新问题：客户端版本和核心版本可能不匹配。

三种处理：核心向后兼容（最简单）；核心声明最低客户端版本；响应里带「最低版本」强制升级。实务上「向后兼容 + 升级提示」组合最好。

性能：一次核心下发（约 40 KB）正常网络 **80–200 ms**，和普通验证请求差不多——因为核心是**附在验证响应里**的，不是单独请求。如果设计成「先验证再单独取核心」，启动时间会翻倍。

对启动速度敏感的工具，可以让核心加载和界面渲染并行：

```python
threading.Thread(target=fetch_core, daemon=True).start()
draw_main_window()
```

## 九、和打包工具的关系

PyInstaller 打出来的是 pyc，十分钟能还原成源码；Nuitka 打出来是机器码，只能反汇编。但**打包器只抬高「读懂」的成本，抬不高「绕过」的成本**——只要判断逻辑在客户端，它就能被改。

真正改变性质的是把核心搬走：解包、脱壳、拷贝文件都拿不到，因为它不在包里。

上线检查：

1. `strings` 扫包，能搜到核心特征字符串吗？（能 → 核心还在包里）
2. 断网启动，是「明确提示后退出」还是「跳过核心继续跑」？（后者是后门）
3. 核心依赖的库，包里都有吗？换干净机器测过吗？
4. 改一次核心，客户端不重新打包能生效吗？

## 十、可运行示例

见 [examples/python/cloud_core.py](../examples/python/cloud_core.py)。其它语言的核心下发与加载示例：

- C#：[examples/csharp/CloudCore.cs](../examples/csharp/CloudCore.cs)（`Assembly.Load(byte[])` + 反射调用，不落盘）
- Java：[examples/java/CloudCore.java](../examples/java/CloudCore.java)（临时 `.jar` + `URLClassLoader`，用完即删）
- PHP：[examples/php/cloud_core.php](../examples/php/cloud_core.php)（`core` 校验后在内存 `eval`，不落盘）
- Lua：[examples/lua/cloud_core.lua](../examples/lua/cloud_core.lua)（`load` / `loadstring` 在内存执行）
- Go：[examples/go/cloud_core/main.go](../examples/go/cloud_core/main.go)（Go 不在 10 种核心语言内，取 `_lang=data` 的 JSON/文本核心；算法逻辑用服务端算法）