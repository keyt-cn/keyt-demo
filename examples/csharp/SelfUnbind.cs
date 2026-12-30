// 卡密通（keyt.cn）C# 自助解绑示例
//
// 运行（在 examples/csharp 目录下）：
//     dotnet run -- unbind
//
// 说明：用户换设备时调用 act=self_unbind 解除卡密绑定，随后可在新设备重新验证。
//   GET check.php?act=self_unbind&card=&mac=&app=&_t=&_n=
//   请求头 X-Kami-SigVer: 2；响应与验证接口同一套签名，必须验签 + 时间窗 + n= 回带校验。
//   成功响应是 ok|解绑成功，...（不是 ok|valid/ok|activate），判断第一段为 ok 即成功。
//   是否开启/扣费/每日次数由开发者后台配置；客户端只展示服务端返回文案。

using System;
using System.Collections.Generic;
using System.Threading.Tasks;

internal static class SelfUnbindDemo
{
    static readonly Dictionary<string, string> UnbindErrors = new()
    {
        ["unbind_disabled"] = "该卡密未开启自助解绑，请联系管理员在后台开启（机器码：{0}）",
        ["not_bound"]       = "当前卡密没有绑定设备，无需解绑，请直接验证",
        ["not_activated"]   = "卡密尚未激活，请先验证/激活后再解绑",
        ["card_not_found"]  = "卡密不存在，请核对后重试",
        ["missing_params"]  = "请求参数不完整，请检查卡密、机器码与应用名",
        ["app_not_found"]   = "应用不存在，请核对账号标识与应用名",
        ["config_error"]    = "应用配置缺失，请联系管理员",
        ["expired"]         = "卡密已过期，无法解绑",
    };

    /// <summary>调用自助解绑。返回 (是否成功, 提示文案)。</summary>
    internal static async Task<(bool Ok, string Message)> UnbindAsync(string card)
    {
        string mac;
        try
        {
            mac = KeytVerify.MachineCode();
        }
        catch (Exception ex)
        {
            return (false, $"无法获取机器码：{ex.Message}");
        }

        string nonce = Guid.NewGuid().ToString("N");
        var q = new List<string>
        {
            "act=self_unbind",
            "card=" + Uri.EscapeDataString(card),
            "mac=" + Uri.EscapeDataString(mac),
            "app=" + Uri.EscapeDataString(KeytVerify.AppName),
            "_t=" + DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            "_n=" + nonce,
        };
        string url = $"{KeytVerify.ApiBase}/{KeytVerify.UserId}/check.php?" + string.Join("&", q);

        string body;
        try
        {
            body = await KeytVerify.FetchAsync(url);
        }
        catch (Exception ex)
        {
            return (false, $"网络连接失败：{ex.Message}，请稍后重试");
        }

        KeytVerify.Parsed p;
        try
        {
            p = KeytVerify.Parse(body);
            KeytVerify.VerifySignature(card, p.Data, p.Ts, p.RsaB64);   // 先验签
            KeytVerify.CheckWindow(p.Ts);
            if (!KeytVerify.HasNonce(p.Data, nonce))
                return (false, "响应与本次请求不匹配（疑似重放），请重试");
        }
        catch (Exception ex)
        {
            return (false, $"响应校验失败：{ex.Message}");
        }

        var parts = p.Data.Split('|');
        if (parts[0] == "ok")
        {
            string msg = parts.Length > 1 && parts[1].Length > 0 ? parts[1] : "解绑成功";
            return (true, msg);
        }
        if (parts[0] == "error")
        {
            string code = parts.Length > 1 ? parts[1] : "unknown";
            if (UnbindErrors.TryGetValue(code, out var mapped))
                return (false, string.Format(mapped, mac));
            // 服务端直接返回的中文提示（每日次数上限/剩余时长不足等）原样展示
            return (false, code);
        }
        return (false, $"未知响应：{KeytVerify.Peek(p.Data)}");
    }

    internal static async Task<int> RunAsync()
    {
        var (ok, msg) = await UnbindAsync(KeytVerify.Card);
        Console.WriteLine((ok ? "解绑成功：" : "解绑失败：") + msg);
        return ok ? 0 : 1;
    }
}
