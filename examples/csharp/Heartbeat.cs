// 卡密通（keyt.cn）C# 心跳示例
//
// 运行（在 examples/csharp 目录下）：
//     dotnet run -- heartbeat
//
// 心跳是续租，不是打招呼：
//   - 间隔 55 秒（不低于 50 秒）
//   - 失败按 5 / 15 / 30 秒退避
//   - 连续失败 5 次退出（可配置 3–5 次）
//
// 55 秒的来源：服务端 120 秒无心跳算离线；后台「验证限制」开启后同一机器码冷却 49 秒；
// 55 秒既大于 49 秒冷却，又给 120 秒阈值留出约一次失败重试的余量。

using System;
using System.Threading.Tasks;

internal static class HeartbeatDemo
{
    const int Interval = 55;               // 秒
    static readonly int[] Backoff = { 5, 15, 30 };
    const int MaxFails = 5;                // 连续失败上限

    internal static async Task<int> RunAsync()
    {
        string card = KeytVerify.Card;
        int fails = 0;

        while (true)
        {
            int wait = Interval;

            try
            {
                string mac = KeytVerify.MachineCode();
                var (url, nonce) = KeytVerify.BuildUrl(card, mac);   // 心跳不带 _core / _lang
                string body = await KeytVerify.FetchAsync(url);
                var p = KeytVerify.Parse(body);
                KeytVerify.VerifySignature(card, p.Data, p.Ts, p.RsaB64);   // 先验签
                KeytVerify.CheckWindow(p.Ts);
                if (!KeytVerify.HasNonce(p.Data, nonce))
                    throw new InvalidOperationException("响应与本次请求不匹配（疑似重放）");

                var parts = p.Data.Split('|');
                if (parts[0] == "ok")
                {
                    fails = 0;
                }
                else if (parts[0] == "error")
                {
                    string code = parts.Length > 1 ? parts[1] : "unknown";
                    if (code == "too_frequent")
                    {
                        // 频率保护属于临时失败：等下一个正常周期再试，不累计失败次数
                        Console.WriteLine("【提示】心跳过于频繁，将在下一周期重试");
                        wait = Interval;
                    }
                    else
                    {
                        // 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
                        Console.WriteLine($"【授权失效】授权已失效（{code}），请检查卡密状态");
                        return 1;
                    }
                }
                else
                {
                    Console.WriteLine($"【授权失效】未知响应：{KeytVerify.Peek(p.Data)}");
                    return 1;
                }
            }
            catch (Exception)
            {
                fails++;
                wait = Backoff[Math.Min(fails - 1, Backoff.Length - 1)];

                // 第 1 次失败只提示，不拦功能；第 3 次开始提示要拦
                if (fails == 1)
                    Console.WriteLine("【提示】网络连接不稳定，正在重试…");
                else if (fails >= 3)
                    Console.WriteLine("【提示】网络连接失败，请检查网络后重试");

                if (fails >= MaxFails)
                {
                    Console.WriteLine($"【授权失效】无法连接验证服务器（连续 {fails} 次失败）");
                    return 1;
                }
            }

            await Task.Delay(wait * 1000);
        }
    }
}
