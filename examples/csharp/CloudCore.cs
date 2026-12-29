// 卡密通（keyt.cn）C# 云端核心下发示例
//
// 运行（在 examples/csharp 目录下）：
//     dotnet run -- cloud
//
// 响应中的业务数据 data 形如：
//     ok|valid|30|43200|n=<nonce>|core=<base64>|core_lang=csharp|core_sha=<sha256>
//   core=（必填）：核心内容 Base64（后台选「C# .NET 程序集 (.dll)」上传的类库 DLL 字节）
//   core_lang=：语言标识，必须与请求的 _lang 一致
//   core_sha=：core 解码后原始字节的 SHA-256（hex），用于完整性核对
//
// 限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
//
// 核心约定入口：public static class KrtCore { public static string Entry(string arg) }
// （按你上传的核心程序集修改 CoreType / CoreMethod，带命名空间时写完整类型名如 "MyNs.KrtCore"）

using System;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading.Tasks;

internal static class CloudCoreDemo
{
    const string Lang = "csharp";

    // 改成你上传核心的入口类型与公开静态方法（见 docs/给AI的任务书.txt 3.2.2）
    const string CoreType = "KrtCore";
    const string CoreMethod = "Entry";

    internal static async Task<int> RunAsync()
    {
        string card = KeytVerify.Card;

        string mac;
        try
        {
            mac = KeytVerify.MachineCode();
        }
        catch (Exception)
        {
            Console.WriteLine("无法识别这台设备，请联系客服协助开通");
            return 1;
        }

        // 首次验证直接带 _core=1：验证成功时核心随同一条响应一起下发（只发一次请求）
        var (url, nonce) = KeytVerify.BuildUrl(card, mac, wantCore: true, lang: Lang);
        string body;
        try
        {
            body = await KeytVerify.FetchAsync(url);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"网络连接失败：{ex.Message}");
            return 1;
        }

        KeytVerify.Parsed p;
        try
        {
            p = KeytVerify.Parse(body);
            KeytVerify.VerifySignature(card, p.Data, p.Ts, p.RsaB64);   // 先验签，再解析 data
            KeytVerify.CheckWindow(p.Ts);
            if (!KeytVerify.HasNonce(p.Data, nonce))
                throw new CryptographicException("响应与本次请求不匹配（疑似重放）");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"响应校验失败：{ex.Message}");
            return 1;
        }

        var parts = p.Data.Split('|');
        if (parts[0] != "ok")
        {
            Console.WriteLine($"验证未通过：{(parts.Length > 1 ? parts[1] : "unknown")}");
            return 1;
        }

        string coreB64 = "", coreLang = "", coreSha = "";
        foreach (var seg in parts)
        {
            if (seg.StartsWith("core=", StringComparison.Ordinal)) coreB64 = seg.Substring(5);
            else if (seg.StartsWith("core_lang=", StringComparison.Ordinal)) coreLang = seg.Substring(10);
            else if (seg.StartsWith("core_sha=", StringComparison.Ordinal)) coreSha = seg.Substring(9);
        }

        if (coreB64.Length == 0)
        {
            // 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
            Console.WriteLine("未取到核心内容：请确认后台已为当前应用上传 csharp 核心（或稍等几秒重试）");
            return 1;
        }

        byte[] raw;
        string actualSha;
        try
        {
            raw = Convert.FromBase64String(coreB64);
            actualSha = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
        }
        catch (Exception)
        {
            Console.WriteLine("核心提取失败：core 不是合法 Base64");
            return 1;
        }

        if (coreLang.Length > 0 && coreLang != Lang)
        {
            Console.WriteLine($"核心提取失败：核心语言不匹配（请求 {Lang}，服务端返回 {coreLang}）");
            return 1;
        }
        if (coreSha.Length > 0 && !string.Equals(coreSha, actualSha, StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("核心提取失败：核心完整性校验失败（core_sha 不一致）");
            return 1;
        }

        // ---- 从内存加载程序集（Assembly.Load(byte[])，不落盘）----
        try
        {
            Assembly asm = Assembly.Load(raw);
            Type type = asm.GetType(CoreType);
            if (type == null)
            {
                Console.WriteLine($"核心加载失败：在程序集中找不到入口类型 {CoreType}（请按你上传的核心修改 CoreType）");
                return 1;
            }

            MethodInfo method = type.GetMethod(CoreMethod, BindingFlags.Public | BindingFlags.Static);
            if (method == null)
            {
                Console.WriteLine($"核心加载失败：找不到公开静态方法 {CoreType}.{CoreMethod}(string)");
                return 1;
            }

            object result = method.Invoke(null, new object[] { "hello" });
            Console.WriteLine($"核心执行结果：{result}");
            return 0;
        }
        catch (TargetInvocationException ex)
        {
            Console.WriteLine($"核心执行失败：{ex.InnerException?.Message ?? ex.Message}");
            return 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"核心执行失败：{ex.Message}");
            return 1;
        }
    }
}
