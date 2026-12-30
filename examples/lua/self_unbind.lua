-- 卡密通（keyt.cn）Lua 自助解绑示例
-- ==================================
--
-- 运行：lua examples/lua/self_unbind.lua（需与 verify.lua 同目录）
--
-- 说明：用户换设备时调用 act=self_unbind 解除卡密绑定，随后可在新设备重新验证。
--   是否开启自助解绑、是否扣时长、每日免费次数/每日次数由开发者后台配置；
--   卡密未开启「自助解绑」开关时返回 unbind_disabled，客户端提示联系管理员开启。
--   客户端只展示服务端返回的文案（含扣费/免费次数/剩余时间），不要自己计算。
--
-- 注意：Lua 不能直接读取网卡，机器码必须由宿主程序传入（下面的 MAC 是演示占位值）。

local dir = (arg and arg[0] or ""):match("^(.*)[/\\]") or "."
package.path = dir .. "/?.lua;" .. package.path

local keyt = require("verify")

local CARD = "TEST-CARD-0001"   -- 换成你的卡密
local MAC  = "A1B2C3D4E5F6MAC"  -- 改成宿主传入的机器码

local r = keyt.self_unbind(CARD, MAC)
if r.ok then
    print("解绑成功：" .. tostring(r.message))
    os.exit(0)
else
    io.stderr:write("解绑失败：" .. tostring(r.message) .. "\n")
    os.exit(1)
end
