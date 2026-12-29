// 卡密通（keyt.cn）网络验证最小示例 — C#
// 目标框架：.NET 6+；.NET Framework 4.8 见文末注释
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;

class Program
{
    // ===================== 改成你自己的 =====================
    const string UserId = "your_user_id";
    const string AppName = "your_app_name";
    const string Card = "TEST-CARD-0000";
    // ========================================================

    const string Base = "https://www.keyt.cn";
    const string PublicKeyPem = @"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----";

    static async Task<int> Main()
    {
        string mac = MachineCode();
        Console.WriteLine("机器码：" + mac);

        string data = await CheckAsync(mac, withCore: true);
        if (data.StartsWith("error|"))
        {
            Console.WriteLine("验证失败：" + data);
            return 1;
        }
        Console.WriteLine("授权成功：" + data);
        return 0;
    }

    static string MachineCode()
    {
        // 机器码规则：MAC 后 6 字节转 12 位大写十六进制 + 后缀 MAC，例 A1B2C3D4E5F6MAC
        // 换网卡会变；多网卡、虚拟机的处理见 docs/machine-code.md
        foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            var raw = nic.GetPhysicalAddress().ToString();
            if (raw.Length == 12)
                return raw.ToUpperInvariant() + "MAC";
        }
        throw new Exception("无法获取机器码");
    }

    static async Task<string> CheckAsync(string mac, bool withCore)
    {
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        string url = $"{Base}/kami/{UserId}/check.php" +
                     $"?card={Uri.EscapeDataString(Card)}" +
                     $"&mac={mac}&app={Uri.EscapeDataString(AppName)}&heart=1" +
                     $"&t={DateTime.Now:yyyyMMddHHmmss}&_t={ts}&_n={nonce}";
        if (withCore) url += "&_core=1&_lang=csharp";

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.Add("X-Kami-SigVer", "2");
        string raw = (await http.GetStringAsync(url)).Trim();

        return ParseAndVerify(raw, nonce);
    }

    static string ParseAndVerify(string raw, string expectedNonce)
    {
        int idx = raw.IndexOf("|sign=", StringComparison.Ordinal);
        if (idx < 0) throw new Exception("响应缺少 sign 字段");

        string body = raw.Substring(0, idx);
        int sep = body.LastIndexOf('|');
        string data = body.Substring(0, sep);
        string ts = body.Substring(sep + 1).Trim();

        if (Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - long.Parse(ts)) > 600)
            throw new Exception("本机时间与服务器相差过大，请校准系统时间");

        int rsaIdx = raw.IndexOf("|rsa=", StringComparison.Ordinal);
        if (rsaIdx < 0) throw new Exception("响应缺少 rsa 字段，检查请求头 X-Kami-SigVer");
        byte[] sig = Convert.FromBase64String(raw.Substring(rsaIdx + 5).Trim());
        if (sig.Length != 256) throw new Exception("签名长度异常");

        string origin = $"{UserId}|{AppName}|{Card}|{data}|{ts}";

        using var rsa = RSA.Create();
        rsa.ImportFromPem(PublicKeyPem);
        bool ok = rsa.VerifyData(
            Encoding.UTF8.GetBytes(origin), sig,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (!ok) throw new Exception("RSA 验签失败，响应可能被篡改");

        if (!("|" + data).Contains("|n=" + expectedNonce))
            throw new Exception("nonce 不一致，疑似重放");

        return data;
    }
}

// .NET Framework 4.8 适配：
//   1) 启动前设置 ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
//   2) ImportFromPem 不可用，改用 RSAParameters（Modulus 256 字节 Base64 + Exponent 01 00 01）
//   3) VerifyData 用 new RSACryptoServiceProvider().VerifyData(bytes, CryptoConfig.MapNameToOID("SHA256"), sig)
