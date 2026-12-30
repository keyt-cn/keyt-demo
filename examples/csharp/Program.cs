// 卡密通（keyt.cn）C# 示例统一入口
// 要求：.NET 8 SDK（用到 RSA.ImportFromPem / Convert.ToHexString / Assembly.Load(byte[])）
//
// 运行（在 examples/csharp 目录下）：
//     dotnet run -- verify      验证（默认）
//     dotnet run -- heartbeat   55 秒心跳循环
//     dotnet run -- cloud       云端核心下发（_lang=csharp）
//     dotnet run -- algo        调用服务端算法
//     dotnet run -- unbind      自助解绑（用户换设备时解绑卡密）
//
// 各示例可独立拆到你的项目中：把对应 .cs 文件连同 Verify.cs 一起复制即可。

using System;
using System.Threading.Tasks;

class Program
{
    static async Task<int> Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0].ToLowerInvariant() : "verify";
        switch (mode)
        {
            case "heartbeat":
                return await HeartbeatDemo.RunAsync();
            case "cloud":
            case "cloud_core":
                return await CloudCoreDemo.RunAsync();
            case "algo":
            case "algo_call":
                return await AlgoCallDemo.RunAsync();
            case "unbind":
            case "self_unbind":
                return await SelfUnbindDemo.RunAsync();
            default:
                return await KeytVerify.RunVerifyAsync();
        }
    }
}
