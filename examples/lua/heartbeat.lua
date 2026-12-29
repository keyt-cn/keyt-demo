-- 卡密通（keyt.cn）Lua 心跳示例
-- ============================
--
-- 运行：lua examples/lua/heartbeat.lua（需与 verify.lua 同目录）
--
-- 心跳是续租，不是打招呼：
--   - 间隔 55 秒（不低于 50 秒）
--   - 失败按 5 / 15 / 30 秒退避
--   - 连续失败 5 次退出（可配置 3–5 次）
--
-- 55 秒的来源：服务端 120 秒无心跳算离线；后台「验证限制」开启后同一机器码冷却 49 秒；
-- 55 秒既大于 49 秒冷却，又给 120 秒阈值留出约一次失败重试的余量（>=50 秒即可）。
--
-- 注意：Lua 不能直接读取网卡，机器码必须由宿主程序传入（下面的 MAC 是演示占位值）。

local dir = (arg and arg[0] or ""):match("^(.*)[/\\]") or "."
package.path = dir .. "/?.lua;" .. package.path

local keyt = require("verify")

local CARD = "TEST-CARD-0001"   -- 换成你的卡密
local MAC  = "A1B2C3D4E5F6MAC"  -- 改成宿主传入的机器码（12 位大写十六进制 + MAC）

local INTERVAL  = 55            -- 秒
local BACKOFF   = { 5, 15, 30 } -- 失败后的等待序列
local MAX_FAILS = 5             -- 连续失败上限

local function sleep(sec)
    local ok, socket = pcall(require, "socket")
    if ok and socket and socket.sleep then
        socket.sleep(sec)
        return
    end
    -- 兜底：系统 sleep（Windows 原生 cmd 没有 sleep，建议安装 luasocket）
    os.execute(string.format("sleep %d", sec))
end

local function lost(msg)
    io.stderr:write("【授权失效】" .. msg .. "\n")
    os.exit(1)
end

local function run(card, mac)
    local fails = 0

    while true do
        local wait = INTERVAL
        -- 心跳请求不带 _core / _lang
        local r = keyt.check(card, mac)

        if r.ok then
            fails = 0
        elseif r.code then
            -- 服务端明确返回的业务错误
            if r.code == "too_frequent" then
                -- 频率保护属于临时失败：等下一个正常周期再试，不累计失败次数
                io.stderr:write("【提示】心跳过于频繁，将在下一周期重试\n")
                wait = INTERVAL
            else
                -- 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
                lost("授权已失效（" .. r.code .. "），请检查卡密状态")
            end
        else
            -- 网络或响应校验失败
            fails = fails + 1
            if fails > #BACKOFF then
                wait = BACKOFF[#BACKOFF]
            else
                wait = BACKOFF[fails]
            end

            -- 第 1 次失败只提示，不拦功能；第 3 次开始提示要拦
            if fails == 1 then
                io.stderr:write("【提示】网络连接不稳定，正在重试…\n")
            elseif fails >= 3 then
                io.stderr:write("【提示】网络连接失败，请检查网络后重试\n")
            end

            if fails >= MAX_FAILS then
                lost(string.format("无法连接验证服务器（连续 %d 次失败）", fails))
            end
        end

        sleep(wait)
    end
end

run(CARD, MAC)
