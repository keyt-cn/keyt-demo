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
在此粘贴平台 RSA 公钥（2048 位）
-----END PUBLIC KEY-----]]

-- ---------------------------------------------------------------- 工具

local function urlencode(s)
    return (tostring(s):gsub("[^%w%-%._~]", function(c)
        return string.format("%%%02X", string.byte(c))
    end))
end

local function base64_encode(s)
    local b = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return ((s:gsub(".", function(x)
        local r, byte = "", x:byte()
        for i = 8, 1, -1 do r = r .. (bit32 and bit32.band(byte, 2 ^ (i - 1)) > 0 and "1" or "0") or "" end
        return r
    end)):gsub("%d%d%d?%d?%d?%d?%d?%d?", function(x)
        if #x < 8 then return "" end
        local c = 0
        for i = 1, 8 do c = c + (x:sub(i, i) == "1" and 1 or 0) * 2 ^ (8 - i) end
        return b:sub(c + 1, c + 1)
    end) .. ("".rep(0))):gsub("$", "="):gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
end

local function base64_decode(s)
    local b = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    s = s:gsub("[^%w%+/=]", "")
    return (s:gsub(".", function(x)
        if x == "=" then return "" end
        local n = b:find(x, 1, true) - 1
        local r = ""
        for i = 6, 1, -1 do r = r .. ((n >> (i - 1)) & 1 == 1 and "1" or "0") end
        return r
    end):gsub("%d%d%d?%d?%d?%d?%d?%d?", function(x)
        if #x < 8 then return "" end
        local c = 0
        for i = 1, 8 do c = c + (x:sub(i, i) == "1" and 1 or 0) * 2 ^ (8 - i) end
        return string.char(c)
    end))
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
    local q = {
        "card=" .. urlencode(card),
        "mac=" .. urlencode(mac),
        "app=" .. urlencode(APP_NAME),
        "heart=" .. (opts.heart == false and "0" or "1"),
        "t=" .. timestamp14(),
        "_t=" .. tostring(os.time()),
        "_n=" .. nonce(),
    }
    if opts.want_core then
        q[#q + 1] = "_core=1"
        q[#q + 1] = "_lang=" .. urlencode(opts.lang or "lua")
    end

    local url = string.format("%s/%s/check.php?%s", API_BASE, USER_ID, table.concat(q, "&"))
    return http_get(url)
end

--- 验证并验签。返回 (是否通过, 提示, 原始响应)。
function M.verify(card, mac, opts)
    local body, err = M.request(card, mac, opts)
    if not body then
        return false, "网络连接失败：" .. tostring(err) .. "，请检查网络后重试"
    end

    -- 解析 <data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
    local data, ts, rsa = body:match("^([^|]*)|([^|]*)|")
    if not data then
        return false, "响应解析失败：段数不足"
    end
    rsa = body:match("|rsa=([A-Za-z0-9+/=]+)")
    if not rsa then
        return false, "响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）"
    end

    local sig = base64_decode(rsa)
    if #sig ~= 256 then
        return false, "签名长度 " .. #sig .. " 字节，RSA-2048 应为 256"
    end

    local raw = table.concat({ USER_ID, APP_NAME, card, data, ts }, "|")

    local okv, verified = pcall(verify_rsa, raw, sig, PUBLIC_KEY_PEM)
    if not okv then
        return false, "验签执行失败：" .. tostring(verified) ..
               "（luaossl 未安装且 openssl 不可用）"
    end
    if not verified then
        return false, "响应校验失败：连接可能被篡改，或公钥/应用名不匹配"
    end

    -- 时间窗
    local drift = math.abs(os.time() - (tonumber(ts) or 0))
    if drift > WINDOW then
        return false, string.format("时间偏差 %d 秒，请校准系统时间", drift)
    end

    if data == "ok" then
        return true, "授权成功", body
    end

    if data:sub(1, 6) == "error|" then
        local code = data:sub(7)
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
            trial_no_mac         = "无法识别这台设备，请联系客服协助开通试用",
            system_locked        = "服务暂时不可用，请稍后重试",
        }
        local text = map[code] or string.format("未知错误（%s），机器码：%s", code, mac)
        if code == "device_mismatch" or code == "online_limit_reached"
           or code == "banned" or code == "trial_no_mac" then
            text = text .. "（机器码：" .. mac .. "）"
        end
        return false, text
    end

    return false, "未知响应：" .. data:sub(1, 80)
end

return M