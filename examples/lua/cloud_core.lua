-- 卡密通（keyt.cn）Lua 云端核心下发示例
-- ======================================
--
-- 运行：lua examples/lua/cloud_core.lua（需与 verify.lua 同目录）
--
-- 响应中的业务数据 data 形如：
--   ok|valid|30|43200|n=<nonce>|core=<base64>|core_lang=lua|core_sha=<sha256>
--   core=（必填）：核心内容 Base64（Lua 为 UTF-8 源码）
--   core_lang=：语言标识，必须与请求的 _lang 一致
--   core_sha=：core 解码后原始字节的 SHA-256（hex），用于完整性核对
--
-- 限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
--
-- 核心约定（示例）：
--   核心脚本执行后 return 一个 table：return { main = function(arg) ... end }
--   （或直接 return 一个函数 function(arg) ... end）。
--   按你后台上传的核心实际入口调整下面的调用部分。
--
-- 注意：Lua 不能直接读取网卡，机器码必须由宿主程序传入（下面的 MAC 是演示占位值）。

local dir = (arg and arg[0] or ""):match("^(.*)[/\\]") or "."
package.path = dir .. "/?.lua;" .. package.path

local keyt = require("verify")

local CARD = "TEST-CARD-0001"   -- 换成你的卡密
local MAC  = "A1B2C3D4E5F6MAC"  -- 改成宿主传入的机器码
local LANG = "lua"

local function to_hex(s)
    return (s:gsub(".", function(c)
        return string.format("%02x", c:byte())
    end))
end

-- SHA-256：优先 luaossl，其次 openssl 命令行；都没有时返回 nil（由调用方显式失败）
local function sha256_hex(data)
    local ok, openssl = pcall(require, "openssl")
    if ok and openssl and openssl.digest then
        local rok, hex = pcall(function()
            local d = openssl.digest.new("sha256")
            d:update(data)
            return to_hex(d:final())
        end)
        if rok then return hex end
    end

    local tmp = os.tmpname()
    local f = io.open(tmp, "wb")
    if not f then return nil end
    f:write(data)
    f:close()
    local p = io.popen('openssl dgst -sha256 "' .. tmp .. '" 2>/dev/null')
    local out = p and p:read("*a") or ""
    if p then p:close() end
    os.remove(tmp)
    local h = out:match("(%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x%x)")
    return h and h:lower() or nil
end

-- 从验签通过后的 data 里拆出核心内容；没有 core 段时返回 nil, ""。
local function extract_core(data, expected_lang)
    local core_b64, core_lang, core_sha = "", "", ""
    for seg in (data .. "|"):gmatch("([^|]*)|") do
        if seg:sub(1, 5) == "core=" then
            core_b64 = seg:sub(6)
        elseif seg:sub(1, 10) == "core_lang=" then
            core_lang = seg:sub(11)
        elseif seg:sub(1, 9) == "core_sha=" then
            core_sha = seg:sub(10)
        end
    end

    if core_b64 == "" then return nil, "" end

    local raw = keyt.base64_decode(core_b64)
    if not raw then error("core 内容不是合法 Base64") end

    if core_lang ~= "" and core_lang ~= expected_lang then
        error("核心语言不匹配：请求 " .. expected_lang .. "，服务端返回 " .. core_lang)
    end

    if core_sha ~= "" then
        local actual = sha256_hex(raw)
        if not actual then
            error("无法校验 core_sha：缺少 luaossl 且 openssl 命令行不可用")
        end
        if actual ~= core_sha:lower() then
            error("核心完整性校验失败（core_sha 不一致）")
        end
    end

    return raw, (core_lang ~= "" and core_lang or expected_lang)
end

local function main()
    -- 首次验证直接带 _core=1：验证成功时核心随同一条响应一起下发（只发一次请求）
    local r = keyt.check(CARD, MAC, { want_core = true, lang = LANG })
    if not r.ok then
        io.stderr:write("验证未通过：" .. (r.message or "unknown") .. "\n")
        return 1
    end

    local ok, src, lang = pcall(extract_core, r.data, LANG)
    if not ok then
        io.stderr:write("核心提取失败：" .. tostring(src) .. "\n")
        return 1
    end
    if not src or src == "" then
        -- 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
        io.stderr:write("未取到核心内容：请确认后台已为当前应用上传 lua 核心（或稍等几秒重试）\n")
        return 1
    end

    -- 在内存中加载执行，不落盘（Lua 5.1/LuaJIT 用 loadstring，5.2+ 用 load）
    local loader = load or loadstring
    local chunk, lerr = loader(src, "=krt_core")
    if not chunk then
        io.stderr:write("核心加载失败：" .. tostring(lerr) .. "\n")
        return 1
    end

    local rok, core = pcall(chunk)
    if not rok then
        io.stderr:write("核心执行失败：" .. tostring(core) .. "\n")
        return 1
    end

    local arg = { card = CARD, mac = MAC }
    local result
    if type(core) == "table" and type(core.main) == "function" then
        result = core.main(arg)
    elseif type(core) == "function" then
        result = core(arg)
    else
        io.stderr:write("核心执行失败：核心需 return { main = function(arg) ... end } 或 return function(arg) ... end\n")
        return 1
    end

    print(string.format("核心校验通过（%s），执行结果：%s", lang, tostring(result)))
    return 0
end

os.exit(main())
