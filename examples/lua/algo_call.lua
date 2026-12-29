-- 卡密通（keyt.cn）Lua 服务端算法调用示例
-- ========================================
--
-- 运行：lua examples/lua/algo_call.lua（需与 verify.lua 同目录）
--
-- 后台「服务端算法」页上传一个纯计算函数（入口固定 function ktr_algo($input, $ctx)）。
-- 调用时客户端只发 input、收结果，算法代码永远不下发。
--
-- 协议（POST JSON）：
--   POST https://www.keyt.cn/kami/<USER_ID>/algo_api.php
--   Content-Type: application/json
--   {"app":"应用名","card":"卡密","mac":"机器码","_n":"32位随机串","_t":Unix秒,"input":任意JSON}
--
-- 成功响应：
--   {"ok":true,"result":<结果>,"result_b64":"<结果 JSON 文本的 Base64>",
--    "n":"<原样回显 _n>","ts":Unix秒,"alg":"RS256","rsa":"<Base64 签名>"}
-- 失败响应：
--   {"ok":false,"code":"<错误码>","msg":"<说明>"}
--
-- 必须验签后才使用结果：
--   1) ok === true、alg == "RS256"、rsa 非空；
--   2) n 与本次 _n 一致，|本机时间 - ts| <= 600；
--   3) 签名原文（7 段，用 | 连接）：
--        <USER_ID>|<APP_NAME>|<卡密>|algo|<本次 _n>|<响应 ts>|<result_b64>
--      用平台 RSA 公钥（PKCS#1 v1.5 + SHA-256）验签，Base64 解码后应为 256 字节；
--   4) 验签通过后，Base64 解码 result_b64 得到结果 JSON 文本——不要直接信任未验签的 result。
--
-- 限制：同一卡密基础 30 次/分钟；不绑定卡按在线上限（max_online）放大，封顶 300 次/分钟；
--       同一 IP 300 次/分钟；后台「限流白名单」内的账号豁免次数限流；
--       单次执行 CPU <= 2 秒、内存 64MB、输入 <= 16KB、输出 <= 64KB；调用不扣卡密时长、不计心跳。
--
-- 注意：Lua 不能直接读取网卡，机器码必须由宿主程序传入（下面的 MAC 是演示占位值）。
--       需要 luasocket（socket.http + ltn12），没有时退回系统 curl。

local dir = (arg and arg[0] or ""):match("^(.*)[/\\]") or "."
package.path = dir .. "/?.lua;" .. package.path

local keyt = require("verify")

local CARD = "TEST-CARD-0001"   -- 换成你的卡密
local MAC  = "A1B2C3D4E5F6MAC"  -- 改成宿主传入的机器码
local TIMEOUT = 15

-- ---------------------------------------------------------------- 极简 JSON
-- 生产项目可换成 cjson / dkjson；这里自带一份不依赖第三方库的实现，便于直接运行。

local function json_escape(s)
    return (tostring(s):gsub('[%c"\\]', function(c)
        if c == '"' then return '\\"' end
        if c == '\\' then return '\\\\' end
        if c == '\n' then return '\\n' end
        if c == '\r' then return '\\r' end
        if c == '\t' then return '\\t' end
        if c == '\b' then return '\\b' end
        if c == '\f' then return '\\f' end
        return string.format('\\u%04x', c:byte())
    end))
end

local function is_array(t)
    if next(t) == nil then return false end -- 空表按对象 {} 编码
    local n = 0
    for k in pairs(t) do
        if type(k) ~= "number" or k < 1 or k % 1 ~= 0 then return false end
        if k > n then n = k end
    end
    for i = 1, n do
        if t[i] == nil then return false end
    end
    return true, n
end

local function json_encode(v)
    local tv = type(v)
    if v == nil then return "null" end
    if tv == "boolean" then return v and "true" or "false" end
    if tv == "number" then
        if v ~= v or v == math.huge or v == -math.huge then return "null" end
        if math.type and math.type(v) == "integer" then return string.format("%d", v) end
        return string.format("%.14g", v)
    end
    if tv == "string" then return '"' .. json_escape(v) .. '"' end
    if tv == "table" then
        local arr, n = is_array(v)
        local out = {}
        if arr then
            for i = 1, n do out[i] = json_encode(v[i]) end
            return "[" .. table.concat(out, ",") .. "]"
        end
        for k, val in pairs(v) do
            out[#out + 1] = '"' .. json_escape(tostring(k)) .. '":' .. json_encode(val)
        end
        return "{" .. table.concat(out, ",") .. "}"
    end
    return '"' .. json_escape(tostring(v)) .. '"'
end

local function json_decode(text)
    local pos = 1
    local len = #text
    local parse_value, parse_array, parse_object

    local function skip_ws()
        while pos <= len do
            local c = text:sub(pos, pos)
            if c == " " or c == "\t" or c == "\r" or c == "\n" then
                pos = pos + 1
            else
                break
            end
        end
    end

    local function parse_string()
        pos = pos + 1 -- 跳过开头引号
        local out = {}
        while pos <= len do
            local c = text:sub(pos, pos)
            if c == '"' then
                pos = pos + 1
                return table.concat(out)
            elseif c == "\\" then
                pos = pos + 1
                local e = text:sub(pos, pos)
                pos = pos + 1
                if e == '"' or e == "\\" or e == "/" then
                    out[#out + 1] = e
                elseif e == "b" then out[#out + 1] = "\b"
                elseif e == "f" then out[#out + 1] = "\f"
                elseif e == "n" then out[#out + 1] = "\n"
                elseif e == "r" then out[#out + 1] = "\r"
                elseif e == "t" then out[#out + 1] = "\t"
                elseif e == "u" then
                    local hex = text:sub(pos, pos + 3)
                    if not hex:match("^%x%x%x%x$") then error("JSON \\u 转义非法") end
                    local cp = tonumber(hex, 16)
                    pos = pos + 4
                    if cp < 0x80 then
                        out[#out + 1] = string.char(cp)
                    elseif cp < 0x800 then
                        out[#out + 1] = string.char(0xC0 + math.floor(cp / 64), 0x80 + cp % 64)
                    elseif cp < 0x10000 then
                        out[#out + 1] = string.char(
                            0xE0 + math.floor(cp / 4096),
                            0x80 + math.floor(cp / 64) % 64,
                            0x80 + cp % 64)
                    else
                        out[#out + 1] = string.char(
                            0xF0 + math.floor(cp / 262144),
                            0x80 + math.floor(cp / 4096) % 64,
                            0x80 + math.floor(cp / 64) % 64,
                            0x80 + cp % 64)
                    end
                else
                    error("JSON 转义字符非法：" .. tostring(e))
                end
            elseif c:byte() < 0x20 then
                error("JSON 字符串含未转义控制字符")
            else
                out[#out + 1] = c
                pos = pos + 1
            end
        end
        error("JSON 字符串未闭合")
    end

    local function parse_number()
        local start = pos
        if text:sub(pos, pos) == "-" then pos = pos + 1 end
        while pos <= len and text:sub(pos, pos):match("%d") do pos = pos + 1 end
        if text:sub(pos, pos) == "." then
            pos = pos + 1
            while pos <= len and text:sub(pos, pos):match("%d") do pos = pos + 1 end
        end
        local e = text:sub(pos, pos)
        if e == "e" or e == "E" then
            pos = pos + 1
            local sgn = text:sub(pos, pos)
            if sgn == "+" or sgn == "-" then pos = pos + 1 end
            while pos <= len and text:sub(pos, pos):match("%d") do pos = pos + 1 end
        end
        local num = text:sub(start, pos - 1)
        local n = tonumber(num)
        if not n then error("JSON 数字非法：" .. num) end
        return n
    end

    local function parse_literal(lit, val)
        if text:sub(pos, pos + #lit - 1) ~= lit then error("JSON 解析失败") end
        pos = pos + #lit
        return val
    end

    parse_array = function()
        pos = pos + 1 -- [
        local arr = {}
        skip_ws()
        if text:sub(pos, pos) == "]" then
            pos = pos + 1
            return arr
        end
        while true do
            arr[#arr + 1] = parse_value()
            skip_ws()
            local c = text:sub(pos, pos)
            if c == "]" then
                pos = pos + 1
                return arr
            end
            if c ~= "," then error("JSON 数组缺少逗号") end
            pos = pos + 1
        end
    end

    parse_object = function()
        pos = pos + 1 -- {
        local obj = {}
        skip_ws()
        if text:sub(pos, pos) == "}" then
            pos = pos + 1
            return obj
        end
        while true do
            skip_ws()
            if text:sub(pos, pos) ~= '"' then error("JSON 对象的 key 必须是字符串") end
            local k = parse_string()
            skip_ws()
            if text:sub(pos, pos) ~= ":" then error("JSON 缺少冒号") end
            pos = pos + 1
            obj[k] = parse_value()
            skip_ws()
            local c = text:sub(pos, pos)
            if c == "}" then
                pos = pos + 1
                return obj
            end
            if c ~= "," then error("JSON 对象缺少逗号") end
            pos = pos + 1
        end
    end

    parse_value = function()
        skip_ws()
        local c = text:sub(pos, pos)
        if c == "" then error("JSON 意外结束") end
        if c == "{" then return parse_object() end
        if c == "[" then return parse_array() end
        if c == '"' then return parse_string() end
        if c == "t" then return parse_literal("true", true) end
        if c == "f" then return parse_literal("false", false) end
        if c == "n" then return parse_literal("null", nil) end
        if c == "-" or c:match("%d") then return parse_number() end
        error("JSON 字符非法：" .. c)
    end

    local value = parse_value()
    skip_ws()
    if pos <= len then error("JSON 末尾有多余内容") end
    return value
end

-- ---------------------------------------------------------------- HTTP POST

local function http_post_json(url, body)
    local ok, http = pcall(require, "socket.http")
    local ok2, ltn12 = pcall(require, "ltn12")
    if ok and ok2 then
        http.TIMEOUT = TIMEOUT
        local chunks = {}
        local res, code = http.request{
            url = url,
            method = "POST",
            headers = {
                ["Content-Type"] = "application/json",
                ["Content-Length"] = tostring(#body),
                ["Accept"] = "application/json",
                ["User-Agent"] = "KeytAlgoDemo/1.0 (Lua)",
            },
            source = ltn12.source.string(body),
            sink = ltn12.sink.table(chunks),
        }
        local text = table.concat(chunks)
        if text ~= "" then return text, code end
        if not res then return nil, "HTTP " .. tostring(code) end
        return text, code
    end

    -- 兜底：调用系统 curl（body 写临时文件，避免命令行转义问题）
    local tmp = os.tmpname()
    local f = io.open(tmp, "wb")
    if not f then return nil, "curl 不可用且无法创建临时文件" end
    f:write(body)
    f:close()
    local cmd = string.format(
        'curl -s -m %d -X POST -H "Content-Type: application/json" -H "Accept: application/json" --data-binary "@%s" "%s"',
        TIMEOUT, tmp, url)
    local p = io.popen(cmd)
    local out = p and p:read("*a") or ""
    if p then p:close() end
    os.remove(tmp)
    if out == "" then return nil, "网络请求失败（curl）" end
    return out, 200
end

-- ---------------------------------------------------------------- 调用算法

--- 调用服务端算法。成功返回 (true, 结果对象)；失败返回 (false, 提示文本)。
local function call_algo(input, card, mac)
    local nonce = keyt.nonce()
    local payload = {
        app = keyt.APP_NAME,
        card = card,
        mac = mac,
        _n = nonce,
        _t = os.time(),
        input = input,
    }

    local url = string.format("%s/%s/algo_api.php", keyt.API_BASE, keyt.USER_ID)
    local raw, err = http_post_json(url, json_encode(payload))
    if not raw then
        return false, "网络连接失败：" .. tostring(err)
    end

    local ok, j = pcall(json_decode, raw)
    if not ok or type(j) ~= "table" then
        return false, "响应不是合法 JSON：" .. raw:sub(1, 160)
    end

    if j.ok ~= true then
        return false, string.format("算法调用失败（%s）：%s",
            tostring(j.code or "unknown"), tostring(j.msg or ""))
    end

    -- ---- 以下校验任何一步不通过，都不要使用结果 ----
    if j.n ~= nonce then
        return false, "响应 n 与本次请求不一致（疑似重放）"
    end

    local ts = tonumber(j.ts)
    if not ts then
        return false, "响应 ts 非法"
    end
    if math.abs(os.time() - ts) > keyt.WINDOW then
        return false, "响应时间戳与本机相差超过 600 秒，请校准系统时间"
    end

    if j.alg ~= "RS256" or type(j.rsa) ~= "string" or j.rsa == "" then
        return false, "响应缺少 RSA 签名（alg/rsa）"
    end

    local result_b64 = tostring(j.result_b64 or "")
    local sig = keyt.base64_decode(j.rsa)
    if not sig then
        return false, "RSA 签名不是合法 Base64"
    end
    if #sig ~= 256 then
        return false, "RSA 签名长度异常：" .. #sig .. " 字节（应为 256）"
    end

    local raw_sig = table.concat({
        keyt.USER_ID, keyt.APP_NAME, card, "algo",
        nonce, string.format("%.0f", ts), result_b64,
    }, "|")

    local okv, verified = pcall(keyt.verify_rsa, raw_sig, sig, keyt.PUBLIC_KEY_PEM)
    if not okv then
        return false, "验签执行失败：" .. tostring(verified)
    end
    if not verified then
        return false, "算法结果验签失败：响应可能被篡改，或账号/应用名不匹配"
    end

    -- 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
    local result_json = keyt.base64_decode(result_b64)
    if not result_json then
        return false, "result_b64 不是合法 Base64"
    end
    local okr, result = pcall(json_decode, result_json)
    if not okr then
        return false, "result_b64 解码后不是合法 JSON：" .. tostring(result)
    end
    return true, result
end

local ok, res = call_algo({ hello = "world" }, CARD, MAC)
if ok then
    print("算法返回：" .. json_encode(res))
    os.exit(0)
else
    io.stderr:write("失败：" .. tostring(res) .. "\n")
    os.exit(1)
end
