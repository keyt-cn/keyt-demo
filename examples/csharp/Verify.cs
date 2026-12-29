// 卡密通（keyt.cn）C# 验证示例
// 目标框架：.NET 6 / .NET 8（用到 RSA.ImportFromPem，.NET Core 3.0 以下不支持）
// 说明：网络验证必须联网；客户端只保存卡密，不缓存验证结果。

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

class KeytVerify
{
    const string UserId   = "your_account_id";
    const string AppName  = "your_app_name";
    const string Card     = "TEST-CARD-0001";
    const string ApiBase  = "https://www.keyt.cn/kami";
    const int    Window   = 600;   // 时间窗 ±600 秒

    const string PublicKeyPem = @"-----BEGIN PUBLIC KEY-----
在此粘贴平台 RSA 公钥（2048 位）
-----END PUBLIC KEY-----";

    static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };

    // ------------------------------------------------------------ 机器码

    /// <summary>12 位大写十六进制 + MAC 后缀，例如 A1B2C3D4E5F6MAC。
    /// 漏掉 MAC 后缀是 device_mismatch 最常见的原因。</summary>
    public static string MachineCode()
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                ni.NetworkInterfaceType != NetworkInterfaceType.Wireless80211)
                continue;

            if (ni.OperationalStatus != OperationalStatus.Up)
                continue;

            var bytes = ni.GetPhysicalAddress().GetAddressBytes();
            if (bytes.Length != 6) continue;

            var sb = new StringBuilder(15);
            foreach (var b in bytes) sb.Append(b.ToString("X2"));
            return sb.ToString() + "MAC";
        }
        throw new InvalidOperationException("无法获取网卡物理地址");
    }

    // ------------------------------------------------------------ 请求

    static string BuildUrl(string card, string mac, bool wantCore = false, string lang = "csharp")
    {
        var ts      = DateTime.Now.ToString("yyyyMMddHHmmss");   // 14 位
        var tUnix   = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();  // 10 位
        var nonce   = Guid.NewGuid().ToString("N");               // 每次都要换

        var q = new List<string>
        {
            "card="  + Uri.EscapeDataString(card),
            "mac="   + Uri.EscapeDataString(mac),
            "app="   + Uri.EscapeDataString(AppName),
            "heart=1",
            "t="     + ts,
            "_t="    + tUnix,
            "_n="    + nonce,
        };
        if (wantCore)
        {
            q.Add("_core=1");
            q.Add("_lang=" + lang);
        }
        return $"{ApiBase}/{UserId}/check.php?" + string.Join("&", q);
    }

    static async Task<string> FetchAsync(string url)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Add("X-Kami-SigVer", "2");       // 少了它响应里不会带 rsa 段
        using var resp = await Http.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    // ------------------------------------------------------------ 验签

    record Parsed(string Data, string Ts, string RsaB64);

    static Parsed Parse(string body)
    {
        // 格式：<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
        var parts = body.Trim().Split('|');
        if (parts.Length < 5)
            throw new FormatException($"响应段数异常（{parts.Length} 段）：{Peek(body)}");

        string data = parts[0], ts = parts[1], rsaB64 = null;
        foreach (var seg in parts)
        {
            if (seg.StartsWith("rsa=")) rsaB64 = seg.Substring(4);
        }
        if (string.IsNullOrEmpty(rsaB64))
            throw new FormatException("响应缺少 rsa 签名段，检查 X-Kami-SigVer 请求头");

        return new Parsed(data, ts, rsaB64);
    }

    static void VerifySignature(string card, string data, string ts, string rsaB64)
    {
        // 签名原文固定五段，只用值，顺序不可换
        var raw = Encoding.UTF8.GetBytes($"{UserId}|{AppName}|{card}|{data}|{ts}");
        var sig = Convert.FromBase64String(rsaB64);

        if (sig.Length != 256)
            throw new CryptographicException($"签名长度 {sig.Length} 字节，RSA-2048 应为 256");

        using var rsa = RSA.Create();
        rsa.ImportFromPem(PublicKeyPem);       // .NET 6+

        // PKCS#1 v1.5，不是 PSS
        if (!rsa.VerifyData(raw, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            throw new CryptographicException("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配");
    }

    static int CheckWindow(string ts)
    {
        var drift = Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - long.Parse(ts));
        if (drift > Window)
            throw new InvalidOperationException($"时间偏差 {drift} 秒，请校准系统时间");
        return (int)drift;
    }

    // ------------------------------------------------------------ 错误码

    static readonly Dictionary<string, (string Text, string Action)> Errors = new()
    {
        ["empty_card"]          = ("请输入卡密", "input"),
        ["invalid_card"]        = ("卡密格式不正确，请检查后重新输入", "input"),
        ["card_not_found"]      = ("卡密不存在，请核对后重试", "input"),
        ["expired"]             = ("卡密已到期，续费后可继续使用", "renew"),
        ["too_frequent"]        = ("操作太频繁，请稍后再试", "cooldown"),
        ["device_mismatch"]     = ("这台设备未授权，请联系客服解绑", "support"),
        ["online_limit_reached"]= ("已在其他设备登录，请先退出或联系客服", "support"),
        ["banned"]              = ("该卡密已被停用，请联系客服", "support"),
        ["trial_used"]          = ("本机已使用过试用，购买后即可继续使用", "renew"),
        ["trial_no_mac"]        = ("无法识别这台设备，请联系客服协助开通试用", "support"),
        ["system_locked"]       = ("服务暂时不可用，请稍后重试", "retry"),
    };

    // ------------------------------------------------------------ 主流程

    public static async Task<(bool Ok, string Message)> VerifyAsync(string card)
    {
        string mac = MachineCode(), body;

        try
        {
            body = await FetchAsync(BuildUrl(card, mac));
        }
        catch (Exception ex)
        {
            return (false, $"网络连接失败：{ex.Message}\n请检查网络后重试");
        }

        Parsed p;
        try
        {
            p = Parse(body);
            VerifySignature(card, p.Data, p.Ts, p.RsaB64);   // 先验签
            CheckWindow(p.Ts);
        }
        catch (Exception ex)
        {
            return (false, $"响应校验失败：{ex.Message}");
        }

        if (p.Data == "ok") return (true, "授权成功");

        if (p.Data.StartsWith("error|"))
        {
            var code = p.Data.Substring(6);
            if (Errors.TryGetValue(code, out var e))
            {
                var text = e.Action == "support" ? $"{e.Text}\n机器码：{mac}" : e.Text;
                return (false, text);
            }
            return (false, $"未知错误（{code}），机器码：{mac}");
        }

        return (false, $"未知响应：{Peek(p.Data)}");
    }

    static string Peek(string s) => s.Length > 80 ? s.Substring(0, 80) + "…" : s;

    static async Task<int> Main()
    {
        var (ok, msg) = await VerifyAsync(Card);
        Console.WriteLine(msg);
        return ok ? 0 : 1;
    }
}