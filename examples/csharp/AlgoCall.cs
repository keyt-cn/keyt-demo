// 卡密通（keyt.cn）C# 服务端算法调用示例
//
// 运行（在 examples/csharp 目录下）：
//     dotnet run -- algo
//
// 后台「服务端算法」页上传一个纯计算函数（入口固定 function ktr_algo($input, $ctx)）。
// 调用时客户端只发 input、收结果，算法代码永远不下发。
//
// 协议（POST JSON）：
//     POST https://www.keyt.cn/kami/<USER_ID>/algo_api.php
//     Content-Type: application/json
//     {"app":"应用名","card":"卡密","mac":"机器码","_n":"32位随机串","_t":Unix秒,"input":任意JSON}
//
// 成功响应：
//     {"ok":true,"result":<结果>,"result_b64":"<结果 JSON 文本的 Base64>",
//      "n":"<原样回显 _n>","ts":Unix秒,"alg":"RS256","rsa":"<Base64 签名>"}
// 失败响应：
//     {"ok":false,"code":"<错误码>","msg":"<说明>"}
//
// 必须验签后才使用结果：
//   1) ok === true、alg == "RS256"、rsa 非空；
//   2) n 与本次 _n 一致，|本机时间 - ts| <= 600；
//   3) 签名原文（7 段，用 | 连接）：
//        <USER_ID>|<APP_NAME>|<卡密>|algo|<本次 _n>|<响应 ts>|<result_b64>
//      用平台 RSA 公钥（PKCS#1 v1.5 + SHA-256）验签，Base64 解码后应为 256 字节；
//   4) 验签通过后，Base64 解码 result_b64 得到结果 JSON 文本——不要直接信任未验签的 result。
//
// 限制：同一卡密基础 30 次/分钟；不绑定卡按在线上限（max_online）放大，封顶 300 次/分钟；
//       同一 IP 300 次/分钟；后台「限流白名单」内的账号豁免次数限流；
//       单次执行 CPU <= 2 秒、内存 64MB、输入 <= 16KB、输出 <= 64KB；调用不扣卡密时长、不计心跳。

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

internal static class AlgoCallDemo
{
    const int TimeWindow = 600;

    internal static async Task<int> RunAsync()
    {
        string card = KeytVerify.Card;

        string mac;
        try
        {
            mac = KeytVerify.MachineCode();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"失败：无法获取机器码：{ex.Message}");
            return 1;
        }

        var input = new Dictionary<string, object> { ["hello"] = "world" };
        try
        {
            string resultJson = await CallAlgoAsync(input, card, mac);
            Console.WriteLine("算法返回：" + resultJson);
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("失败：" + ex.Message);
            return 1;
        }
    }

    /// <summary>调用服务端算法。成功返回结果 JSON 文本；失败抛出带原因的异常。</summary>
    static async Task<string> CallAlgoAsync(object input, string card, string mac)
    {
        string nonce = Guid.NewGuid().ToString("N");
        var payload = new Dictionary<string, object>
        {
            ["app"] = KeytVerify.AppName,
            ["card"] = card,
            ["mac"] = mac,
            ["_n"] = nonce,
            ["_t"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["input"] = input,
        };
        string json = JsonSerializer.Serialize(payload);
        string url = $"{KeytVerify.ApiBase}/{KeytVerify.UserId}/algo_api.php";

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        req.Headers.TryAddWithoutValidation("Accept", "application/json");
        req.Headers.TryAddWithoutValidation("User-Agent", "KeytAlgoDemo/1.0 (C#)");

        using var resp = await http.SendAsync(req);
        string raw = await resp.Content.ReadAsStringAsync();

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(raw);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}：响应不是合法 JSON：{KeytVerify.Peek(raw)}");
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new InvalidOperationException($"HTTP {(int)resp.StatusCode}：响应不是 JSON 对象");

            if (!root.TryGetProperty("ok", out var okEl) || okEl.ValueKind != JsonValueKind.True)
            {
                string code = GetString(root, "code") ?? "unknown";
                string msg = GetString(root, "msg") ?? "";
                throw new InvalidOperationException($"算法调用失败（{code}）：{msg}");
            }

            // ---- 以下校验任何一步不通过，都不要使用结果 ----
            if (GetString(root, "n") != nonce)
                throw new InvalidOperationException("响应 n 与本次请求不一致（疑似重放）");

            if (!root.TryGetProperty("ts", out var tsEl) || !tsEl.TryGetInt64(out long ts))
                throw new InvalidOperationException("响应 ts 非法");
            if (Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - ts) > TimeWindow)
                throw new InvalidOperationException("响应时间戳与本机相差超过 600 秒，请校准系统时间");

            string alg = GetString(root, "alg");
            string rsaB64 = GetString(root, "rsa");
            if (alg != "RS256" || string.IsNullOrEmpty(rsaB64))
                throw new InvalidOperationException("响应缺少 RSA 签名（alg/rsa）");

            string resultB64 = GetString(root, "result_b64") ?? "";
            byte[] sig;
            try
            {
                sig = Convert.FromBase64String(rsaB64);
            }
            catch (FormatException)
            {
                throw new InvalidOperationException("RSA 签名不是合法 Base64");
            }
            if (sig.Length != 256)
                throw new InvalidOperationException($"RSA 签名长度异常：{sig.Length} 字节（应为 256）");

            string rawSig = $"{KeytVerify.UserId}|{KeytVerify.AppName}|{card}|algo|{nonce}|{ts}|{resultB64}";
            using var rsa = RSA.Create();
            rsa.ImportFromPem(KeytVerify.PublicKeyPem);
            bool verified = rsa.VerifyData(
                Encoding.UTF8.GetBytes(rawSig), sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (!verified)
                throw new InvalidOperationException("算法结果验签失败：响应可能被篡改，或账号/应用名不匹配");

            // 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
            byte[] resultBytes;
            try
            {
                resultBytes = Convert.FromBase64String(resultB64);
            }
            catch (FormatException)
            {
                throw new InvalidOperationException("result_b64 不是合法 Base64");
            }
            string resultJson = Encoding.UTF8.GetString(resultBytes);
            using var resultDoc = JsonDocument.Parse(resultJson);
            return resultDoc.RootElement.GetRawText();
        }
    }

    static string GetString(JsonElement root, string name)
    {
        return root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
    }
}
