-- 卡密通（keyt.cn）Lua 验证示例
-- ============================
--
-- 适用：游戏辅助脚本、工具插件、嵌入式 Lua 5.3/5.4、LuaJIT
--
-- 依赖二选一：
--   A. luaossl（推荐）：luarocks install luaossl
--   B. 系统 openssl 可执行文件（兜底，不推荐用于生产）
--
-- 说明：网络验证必须联网；客户端只存卡密，不缓存验证结果。
-- 注意：Lua 本身没有读取网卡的能力，机器码要由宿主程序传入。

local M = {}

-- ---------------------------------------------------------------- 配置

local USER_ID   = "your_account_id"
local APP_NAME  = "your_app_name"
local API_BASE  = "https://www.keyt.cn/kami"
local WINDOW    = 600

local PUBLIC_KEY_PEM = [[-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----]]

-- ---------------------------------------------------------------- 工具

local function urlencode(s)
    return (tostring(s):gsub("[^%w%-%._~]", function(c)
        return string.format("%%%02X", string.byte(c))
    end))
end

local B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

-- 纯算术版 Base64 解码：不依赖 bit32 / 位运算符，Lua 5.1 / 5.3 / 5.4 / LuaJIT 均可运行
local function base64_decode(s)
    s = s:gsub("[^%w%+/=]", "")
    local chunks, buf, bn = {}, {}, 0
    local val, bits = 0, 0
    for i = 1, #s do
        local ch = s:sub(i, i)
        if ch ~= "=" then
            local idx = B64_CHARS:find(ch, 1, true)
            if not idx then return nil end
            val = val * 64 + (idx - 1)
            bits = bits + 6
            if bits >= 8 then
                bits = bits - 8
                local div = 2 ^ bits
                local byte = math.floor(val / div)
                val = val - byte * div
                bn = bn + 1
                buf[bn] = string.char(byte)
                if bn >= 4096 then
                    chunks[#chunks + 1] = table.concat(buf, "", 1, bn)
                    bn = 0
                end
            end
        end
    end
    if bn > 0 then chunks[#chunks + 1] = table.concat(buf, "", 1, bn) end
    return table.concat(chunks)
end

local function nonce()
    -- 不强求密码学随机：nonce 的作用是保证每次请求不同
    math.randomseed(os.time() + math.floor(os.clock() * 1000))
    local t = {}
    for i = 1, 16 do t[i] = string.format("%02x", math.random(0, 255)) end
    return table.concat(t)
end

local function timestamp14()
    return os.date("%Y%m%d%H%M%S")
end

local function has_nonce(data, n)
    for seg in (data .. "|"):gmatch("([^|]*)|") do
        if seg == "n=" .. n then return true end
    end
    return false
end

-- ---------------------------------------------------------------- HTTP

local function http_get(url)
    -- 优先用 luasocket；没有则退回 curl
    local ok, http = pcall(require, "socket.http")
    if ok then
        http.TIMEOUT = 8
        local body, code = http.request{
            url = url,
            headers = { ["X-Kami-SigVer"] = "2" },   -- 少了它响应不带 rsa 段
        }
        if not body or (code and code ~= 200) then
            return nil, "HTTP " .. tostring(code)
        end
        return body
    end

    local tmp = os.tmpname()
    local cmd = string.format(
        'curl -s -m 8 -H "X-Kami-SigVer: 2" "%s" -o "%s"', url, tmp)
    os.execute(cmd)
    local f = io.open(tmp, "rb")
    if not f then return nil, "curl 不可用" end
    local body = f:read("*a")
    f:close()
    os.remove(tmp)
    if body == "" then return nil, "网络请求失败" end
    return body
end

-- ---------------------------------------------------------------- 验签

local function verify_rsa(raw, sig, pem)
    -- 方案 A：luaossl
    local ok, openssl = pcall(require, "openssl")
    if ok then
        local pkey = openssl.pkey.new(pem)
        return pkey:verify(raw, sig, "sha256") == true   -- luaossl 默认 PKCS#1 v1.5
    end

    -- 方案 B：调用 openssl 命令行
    local okpem = os.tmpname()
    local okraw = os.tmpname()
    local oksig = os.tmpname()
    local function write(p, data)
        local f = assert(io.open(p, "wb")); f:write(data); f:close()
    end
    write(okpem, pem); write(okraw, raw); write(oksig, sig)

    local cmd = string.format(
        'openssl dgst -sha256 -verify "%s" -signature "%s" "%s" 2>&1',
        okpem, oksig, okraw)
    local pipe = io.popen(cmd)
    local out = pipe:read("*a") or ""
    pipe:close()

    os.remove(okpem); os.remove(okraw); os.remove(oksig)
    return out:find("Verified OK", 1, true) ~= nil
end

-- ---------------------------------------------------------------- 主体

--- 发送一次验证/心跳请求。
-- @param card 卡密
-- @param mac  机器码（12 位大写十六进制 + MAC），由宿主程序提供
-- @param opts { want_core = bool, lang = string, heart = bool }
function M.request(card, mac, opts)
    opts = opts or {}
    local n = nonce()
    local q = {
        "card=" .. urlencode(card),
        "mac=" .. urlencode(mac),
        "app=" .. urlencode(APP_NAME),
        "heart=" .. (opts.heart == false and "0" or "1"),
        "t=" .. timestamp14(),
        "_t=" .. tostring(os.time()),
        "_n=" .. n,
    }
    if opts.want_core then
        q[#q + 1] = "_core=1"
        q[#q + 1] = "_lang=" .. urlencode(opts.lang or "lua")
    end

    local url = string.format("%s/%s/check.php?%s", API_BASE, USER_ID, table.concat(q, "&"))
    local body, err = http_get(url)
    if not body then return nil, err end
    return body, n
end

-- ---------------------------------------------------------------- 错误码文案

local function error_text(code, mac)
    local map = {
        empty_card           = "请输入卡密",
        invalid_card         = "卡密格式不正确，请检查后重新输入",
        card_not_found       = "卡密不存在，请核对后重试",
        expired              = "卡密已到期，续费后可继续使用",
        too_frequent         = "操作太频繁，请稍后再试",
        device_mismatch      = "这台设备未授权，请联系客服解绑",
        online_limit_reached = "已在其他设备登录，请先退出或联系客服",
        banned               = "该卡密已被停用，请联系客服",
        trial_used           = "本机已使用过试用，购买后即可继续使用",
        system_locked        = "服务暂时不可用，请稍后重试",
        missing_params       = "请求参数不完整，请检查账号、应用名、机器码与卡密",
        app_not_found        = "应用不存在，请核对账号标识与应用名",
    }
    local text = map[code] or string.format("未知错误（%s），机器码：%s", code, mac)
    if code == "device_mismatch" or code == "online_limit_reached"
       or code == "banned" or code == "missing_params" or code == "app_not_found" then
        text = text .. "（机器码：" .. mac .. "）"
    end
    return text
end

-- ---------------------------------------------------------------- 结构化校验

--- 发送验证/心跳请求，完成解析、验签、时间窗与 nonce 回带校验。
-- 返回 table：
--   ok       true 表示验签通过且业务成功
--   error    true 表示网络或响应校验失败（可按普通失败退避重试）
--   code     服务端明确返回的错误码（如 expired / too_frequent）
--   message  给用户看的提示
--   data     验签通过后的 data 原文（ok=true 或业务错误时）
--   body     原始响应（通过校验时）
-- 公共校验：解析响应 + RSA 验签 + 时间窗 + nonce 回带校验。
-- 成功返回 { ok = true, data = ..., body = ... }；失败返回 { ok = false, error = true, message = ... }。
local function validate_body(card, body, req_nonce)
    -- 响应：<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
    -- data 本身也可能含竖线（ok|valid|30|43200|n=xxx、error|card_not_found|n=xxx），
    -- 先按 "|sign=" 切掉尾部，再从左侧最后一个 "|" 拆出 ts，前面全部是 data。
    local sign_idx = body:find("|sign=", 1, true)
    if not sign_idx then
        return { ok = false, error = true, message = "响应解析失败：缺少 sign 段" }
    end
    local head = body:sub(1, sign_idx - 1)
    local sep = head:match("^.*()|")
    if not sep then
        return { ok = false, error = true, message = "响应解析失败：缺少时间戳段" }
    end
    local data = head:sub(1, sep - 1)
    local ts = head:sub(sep + 1)
    if not ts:match("^%d+$") then
        return { ok = false, error = true, message = "响应解析失败：时间戳非法" }
    end
    local rsa = body:match("|rsa=([A-Za-z0-9+/=]+)")
    if not rsa then
        return { ok = false, error = true, message = "响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）" }
    end

    local sig = base64_decode(rsa)
    if not sig then
        return { ok = false, error = true, message = "rsa 签名不是合法 Base64" }
    end
    if #sig ~= 256 then
        return { ok = false, error = true, message = "签名长度 " .. #sig .. " 字节，RSA-2048 应为 256" }
    end

    local raw = table.concat({ USER_ID, APP_NAME, card, data, ts }, "|")
    local okv, verified = pcall(verify_rsa, raw, sig, PUBLIC_KEY_PEM)
    if not okv then
        return { ok = false, error = true,
                 message = "验签执行失败：" .. tostring(verified) ..
                           "（luaossl 未安装且 openssl 不可用）" }
    end
    if not verified then
        return { ok = false, error = true,
                 message = "响应校验失败：连接可能被篡改，或公钥/应用名不匹配" }
    end

    -- 时间窗
    local drift = math.abs(os.time() - (tonumber(ts) or 0))
    if drift > WINDOW then
        return { ok = false, error = true,
                 message = string.format("时间偏差 %d 秒，请校准系统时间", drift) }
    end

    -- 防重放第二层：响应 data 里必须回带本次请求的 _n
    if not has_nonce(data, req_nonce) then
        return { ok = false, error = true, message = "响应与本次请求不匹配（疑似重放），请重试" }
    end

    return { ok = true, data = data, body = body }
end

--- 发送验证/心跳请求，完成解析、验签、时间窗与 nonce 回带校验。
-- 返回 table：
--   ok       true 表示验签通过且业务成功
--   error    true 表示网络或响应校验失败（可按普通失败退避重试）
--   code     服务端明确返回的错误码（如 expired / too_frequent）
--   message  给用户看的提示
--   data     验签通过后的 data 原文（ok=true 或业务错误时）
--   body     原始响应（通过校验时）
function M.check(card, mac, opts)
    local body, req_nonce = M.request(card, mac, opts)
    if not body then
        return { ok = false, error = true,
                 message = "网络连接失败：" .. tostring(req_nonce) .. "，请检查网络后重试" }
    end

    local v = validate_body(card, body, req_nonce)
    if not v.ok then return v end
    local data = v.data

    local parts = {}
    for seg in (data .. "|"):gmatch("([^|]*)|") do parts[#parts + 1] = seg end

    if parts[1] == "ok" then
        local kind = parts[2] or ""
        local msg = "授权成功"
        if kind == "valid" and parts[4] then
            msg = string.format("授权成功：剩余 %s 天 %s 分钟", parts[3], parts[4])
        elseif kind == "activate" and parts[4] then
            msg = string.format("激活成功：共 %s 天，剩余 %s 分钟", parts[3], parts[4])
        elseif kind == "permanent" then
            msg = "授权成功：终身卡"
        end
        return { ok = true, data = data, body = body, message = msg }
    end

    if parts[1] == "error" then
        local code = parts[2] or "unknown"
        return { ok = false, code = code, data = data, body = body, message = error_text(code, mac) }
    end

    return { ok = false, error = true, message = "未知响应：" .. data:sub(1, 80) }
end

-- ---------------------------------------------------------------- 自助解绑

local function unbind_error_text(code, mac)
    local map = {
        unbind_disabled = "该卡密未开启自助解绑，请联系管理员在后台开启（机器码：" .. mac .. "）",
        not_bound       = "当前卡密没有绑定设备，无需解绑，请直接验证",
        not_activated   = "卡密尚未激活，请先验证/激活后再解绑",
        card_not_found  = "卡密不存在，请核对后重试",
        missing_params  = "请求参数不完整，请检查卡密、机器码与应用名",
        app_not_found   = "应用不存在，请核对账号标识与应用名",
        config_error    = "应用配置缺失，请联系管理员",
        expired         = "卡密已过期，无法解绑",
    }
    return map[code] or code
end

--- 自助解绑（act=self_unbind）。返回 { ok, message, code?, body? }。
function M.self_unbind(card, mac)
    local n = nonce()
    local q = {
        "act=self_unbind",
        "card=" .. urlencode(card),
        "mac=" .. urlencode(mac),
        "app=" .. urlencode(APP_NAME),
        "_t=" .. tostring(os.time()),
        "_n=" .. n,
    }
    local url = string.format("%s/%s/check.php?%s", API_BASE, USER_ID, table.concat(q, "&"))
    local body, err = http_get(url)
    if not body then
        return { ok = false, message = "网络连接失败：" .. tostring(err) .. "，请稍后重试" }
    end

    local v = validate_body(card, body, n)
    if not v.ok then return v end

    local parts = {}
    for seg in (v.data .. "|"):gmatch("([^|]*)|") do parts[#parts + 1] = seg end

    if parts[1] == "ok" then
        local msg = (parts[2] and parts[2] ~= "") and parts[2] or "解绑成功"
        return { ok = true, message = msg, body = body }
    end
    if parts[1] == "error" then
        local code = parts[2] or "unknown"
        return { ok = false, code = code, message = unbind_error_text(code, mac), body = body }
    end
    return { ok = false, message = "未知响应：" .. v.data:sub(1, 80) }
end

--- 验证并验签。返回 (是否通过, 提示, 原始响应)。
function M.verify(card, mac, opts)
    local r = M.check(card, mac, opts)
    return r.ok == true, r.message, r.body
end

-- ---------------------------------------------------------------- 导出给其它示例

M.USER_ID = USER_ID
M.APP_NAME = APP_NAME
M.API_BASE = API_BASE
M.WINDOW = WINDOW
M.PUBLIC_KEY_PEM = PUBLIC_KEY_PEM
M.base64_decode = base64_decode
M.verify_rsa = verify_rsa
M.nonce = nonce

return M
