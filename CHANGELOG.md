# 变更记录

## 2026-12

**2027-01-02 更新下载链接支持后台配置（get_update_url）**

- `check.php` 新增公开只读接口 `act=get_update_url&app=<APP>`，返回后台「版本管理」配置的更新链接纯文本（未配置返回空）；应用被锁死时与其它公开接口一样返回 `error|system_locked`
- `kamiguanlihoutai.php` 版本管理页新增「📥 更新下载链接（可选）」配置项（保存接口 `save_update_url`，仅允许 http/https、≤500 字符，写操作日志 `save_update_url`）
- `python/kami_v2.py`：强制更新界面优先请求 `get_update_url()` 使用后台链接，未配置（或请求失败）时回退 `Config.UPDATE_URL`
- 任务书 3.7.1/3.7.3/A5、验收第 20 项与开发者说明同步说明更新链接配置与兜底顺序
- 新增服务器补丁 `服务器补丁-后台配置更新链接-20270102.zip`（check.php、kamiguanlihoutai.php 模板 + qq345205377 副本）；刷新两个开发者对接包


**2027-01-02 任务书再强化：心跳重复下载核心的真实事故记录与 3.1.7 交付前自检**

- 顶部警示补充 2027-01 真实事故：心跳 URL 每次带 `_core=1&_lang=data`，响应 6,830,003 字节/次，单设备约 10.7GB/天，平台日流量从 4GB 涨到 21GB
- 新增 3.1.7「交付前核心下载自检」：静态检查（`_core`/`_lang` 只允许出现在首次验证处；`want_core`/`need_download`/`force_core`/`quick` 等开关必须真正生效，禁止写死）、运行期实测（逐次记录请求 URL 与响应字节数，心跳响应 <10KB 且无 `core=`，5 分钟核心下载次数=1）、禁止的“伪修复”写法
- 验收清单第 22 项补充心跳响应大小（<10KB）与原始记录要求，新增第 23 项「请求函数开关自检」；Q8 与第七节汇报同步补充


**2027-01-01 任务书与说明：禁止心跳/租约重复下载云端核心（防流量爆炸）**

- 背景：排查发现部分 AI 接入的客户端在每次 55 秒心跳都重新下载 6~8MB 云端核心（验证函数写死 `need_download=True` / 忽略 `want_core` 参数 / 心跳调用带 `_core=1` 的请求），单设备一天 8~12GB 流量
- `docs/给AI的任务书.txt`：顶部新增「心跳与租约绝不能下载核心」硬性提醒；3.1.1 强化 `_core`/`_lang` 仅首次验证带；3.1.5 核心只下载一次并缓存；3.1.6 重写为含防重复下载要求、正确示例 `request_card(card, mac, want_core)` 与反例；3.2 所有语言通用要求；路线 A A1/A2 明确 `kami_v2` 心跳 `verify_card(quick=True)`、`require_lease()` 不联网、`on_success` 不重下核心；3.4 验收新增第 22 项「核心只下载一次」；3.5 新增 Q8 流量异常排查；第六节硬性禁止、第七节汇报同步补充
- `docs/开发者说明.txt`：第五节新增「心跳绝不下载核心（防流量爆炸）」提醒；常见问题新增第 13 条「用户反馈流量异常大」排查与修复步骤
- 同步刷新主目录与豆包专用两个「卡密通云下发开发者对接包（Python+多语言）.zip」


**2026-12-31 任务书补全：公告显示、版本检测、自定义内容（两条路线都必做）**

- `docs/给AI的任务书.txt`：新增 3.7 公告显示、版本检测与自定义内容章节（`get_notice` / `get_version` / `get_custom1` / `get_custom2` 公开纯文本接口、公告显示要求、版本号逐段数值比较与强制更新、自定义内容展示）；顶部目录与必做提醒、路线 A 任务 A5、3.4 验收清单第 19~21 项、第六节硬性禁止、第七节汇报同步补充
- `docs/开发者说明.txt`：开头必做提醒补「自助解绑 / 公告显示 / 版本检测」；新增第八节「公告显示、版本检测、自定义内容与自助解绑（后台操作说明）」；修正核心容量口径（单应用 30MB / 单账号 200MB）与版本号三处同步说明；常见问题补自助解绑、发现新版本、改公告/版本不生效
- 同步刷新主目录与豆包专用两个「卡密通云下发开发者对接包（Python+多语言）.zip」内的任务书与开发者说明


**2026-12-30 新增自助解绑（act=self_unbind）文档与示例**

- 新增 `docs/self-unbind.md`：请求/响应协议、验签与 nonce 回带、成功判定（`ok|解绑成功，...`）、错误码（`unbind_disabled` / `not_bound` / `not_activated` / 每日次数上限 / 剩余时长不足等）、后台开关与扣费/次数规则、UI 要求
- 新增自助解绑示例：`examples/python/self_unbind.py`、`examples/js/self_unbind.mjs`、`examples/go/self_unbind/main.go`（`keyt.SelfUnbind`）、`examples/java/SelfUnbind.java`、`examples/csharp/SelfUnbind.cs`（`dotnet run -- unbind`）、`examples/php/self_unbind.php`、`examples/lua/self_unbind.lua`、`examples/cpp/verify.cpp --unbind`
- `docs/给AI的任务书.txt` 新增 3.6 自助解绑章节（两条路线都必做）、A4 任务、顶部提示、3.1.4 错误码、3.4 验收第 16~18 项、Q3 与第六节硬性禁止；要求软件必须带可见的自助解绑入口
- `kami_v2.py`：完善 `self_unbind` 文案解析（只取第二段，避免拼入 `n=...`）、补充 `unbind_disabled` / `not_bound` / `not_activated` 等错误码翻译，更新确认提示文案
- 同步 README / llms.txt / `docs/error-codes.md` / CHANGELOG


**2026-12-30 任务书补充访问频率限制（一秒不超过 3 次）**

- `docs/给AI的任务书.txt` 在开头醒目提示、3.1.1 请求规范、3.4 验收清单、第六节硬性禁止四处补充：AI 自己测试/脚本访问卡密通网站一秒内不要超过 3 次请求（串行、每两次间隔 ≥350ms），禁止并发压测与死循环刷接口；客户端不得高频轮询或失败后无间隔连发；收到 `too_frequent` / 限流提示立即退避，不要换 IP、域名、卡密或账号绕过


**2026-12-29 补齐 Go / Java / C# / PHP / Lua 心跳、云端核心、服务端算法示例**

- 新增 5 种语言 × 3 个示例（与 Python 四件套对齐）：
  - Go：`examples/go` 改为 `go.mod` + 公共包 `keyt` + `verify / heartbeat / cloud_core / algo_call` 四个子命令；Go 不在平台 10 种云端核心语言内，`cloud_core` 演示取 `data` 类核心（`_lang=data`），算法逻辑走服务端算法
  - Java：新增 `Heartbeat.java`、`CloudCore.java`（临时 `.jar` + `URLClassLoader`）、`AlgoCall.java`（自带极简 JSON，无第三方依赖）；修正 `Verify.java` 头部要求为 JDK 17+（`record` / 文本块实际需要 16+ / 15+）
  - C#：新增 `KeytDemo.csproj`、`Program.cs` 与 `Heartbeat.cs`、`CloudCore.cs`（`Assembly.Load(byte[])` + 反射）、`AlgoCall.cs`（`System.Text.Json`）；`Verify.cs` 辅助方法改为程序集内可见、入口移到 `Program.cs`
  - PHP：新增 `heartbeat.php`、`cloud_core.php`、`algo_call.php`；`verify.php` 的 CLI 演示块改为仅直接执行时运行，可被其它示例 `require`
  - Lua：新增 `heartbeat.lua`、`cloud_core.lua`、`algo_call.lua`；`verify.lua` 重写 Base64 解码为纯算术实现（Lua 5.1–5.4 / LuaJIT 通用），并导出 `check` 与验签/解码辅助函数
- 所有心跳示例统一：55 秒间隔、5 / 15 / 30 秒退避、连续 5 次失败退出、`too_frequent` 按临时失败处理、其它业务错误立即失效
- 所有云端核心示例统一：先验签 + 时间窗 + nonce 回带，再解析 `core=` / `core_lang=` / `core_sha=`，校验语言与 SHA-256；没有 `core=` 时显式失败，不静默跳过
- 所有服务端算法示例统一：POST JSON、核对 `n` / `ts` / `alg` / `rsa`、按 `USER_ID|APP_NAME|card|algo|_n|ts|result_b64` 验签、验签通过后才解码 `result_b64`
- 同步更新 `README.md`、`llms.txt` 与 `docs/heartbeat.md`、`docs/cloud-core.md`、`docs/server-algo.md`、`docs/signature.md` 的示例索引与运行说明

**2026-12-29 协议与示例核对修正**

- 修正全部语言示例（Python / C# / JS / PHP / Go / Java / Lua / 易语言 / 新增 C++）的响应解析：`data` 本身含竖线（`ok|valid|30|43200|n=...`、`error|card_not_found|n=...`），统一改为先按 `|sign=` 切尾、再从左侧最后一个 `|` 拆出 `ts` 与 `data`；成功判定从 `data == "ok"` 改为按第一段判断，错误码取第二段
- 所有示例补齐 `n=` 回带校验（防重放），并内置平台 RSA 公钥，只需改 `USER_ID` / `APP_NAME` / `CARD` 即可运行
- 修正 `examples/python/cloud_core.py`：按真实响应字段解析 `core=`（Base64）、`core_lang=`、`core_sha=`，增加语言与 SHA-256 校验、错误响应处理与显式降级
- 新增 `examples/cpp/verify.cpp`（libcurl + OpenSSL）与 `examples/python/algo_call.py`（服务端算法 POST 调用、RSA 验签、`result_b64` 解码）
- 修正文档口径：在线判定 120 秒（不是 60 秒）、验证限制冷却 49 秒（后台文案 50 秒）、心跳 55 秒的来历、服务端真实 Redis 心跳结构（替换原虚构 SQL 表）、试用卡真实规则（单张 5 分钟~30 天；账号级规则：同一设备 window_days 天内最多 max_times 次，跨所有试用卡累计，仅首次激活计次）
- 新增服务端算法完整 HTTP 协议、签名原文、限额与错误码文档；云端核心补充响应字段、下发限额（同卡 60 秒 10 次）与上传容量（10MB / 30MB / 200MB）
- 接口参考 / 快速开始 / 签名 / 错误码文档统一补充 `data` 含竖线时的正确拆分方式与 `n=` 校验


**文档体系扩充**

- README 重写为完整文档索引，新增「先看事实」与「能防什么、防不住什么」两节
- 新增 `llms.txt`：给 AI 检索与引用用的事实清单
- 新增 `docs/` 专题文档 11 篇：快速开始、接口参考、签名与验签、错误码、心跳与租约、机器码、云端核心下发、服务端算法、试用卡、安全边界、常见问题
- 新增 `examples/` 多语言示例 10 个：Python（验证 / 心跳 / 云端核心）、C#、JavaScript、PHP、Go、Java、Lua、易语言
- 保留原有 `python/`、`php/`、`csharp/` 最小示例与 `docs/` 对接任务书，旧链接仍然有效

**示例与索引校验**

- `examples/` 10 个示例全部落盘并逐一对齐平台口径；Go 示例补齐 `crypto/rand`、`io` 依赖，可直接编译运行
- README / llms.txt 的示例索引逐条核对，无死链；Java 示例改为 JDK 11 的 `HttpClient` 实现
- `docs/faq.md` 扩充为 25 条，覆盖「以后会不会收费」「数据能否导出」等迁移相关追问

**口径修正（与平台代码对齐）**

- 删除「验证缓存 24 小时（Session + Cookie）」的表述——平台客户端不缓存验证结果，每次启动都要联网验证
- 心跳连续失败次数由「3 次」改为「5 次（可配 3–5 次）」，与 `MAX_HEARTBEAT_FAILS` 一致
- 心跳失败退避由「5 / 10 秒」改为「5 / 15 / 30 秒」，与实现一致
- 防重放窗口由「120 秒」改为「600 秒」，与客户端侧时间窗一致
- 机器码说明统一为「MAC 后 6 字节 + 大写 + MAC 后缀」，删除「CPU 序列号 + 磁盘卷序列号」的建议（与官方规则不一致）

## v1.0

- 首次发布：Python / C# / PHP 最小示例，《给 AI 的任务书》《开发者说明》，对接包