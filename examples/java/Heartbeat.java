// 卡密通（keyt.cn）Java 心跳示例
// 要求：JDK 17+
//
// 编译运行（与 Verify.java 同目录一起编译）：
//     javac -encoding UTF-8 examples/java/*.java
//     java Heartbeat
//
// 心跳是续租，不是打招呼：
//   - 间隔 55 秒（不低于 50 秒）
//   - 失败按 5 / 15 / 30 秒退避
//   - 连续失败 5 次退出（可配置 3–5 次）
//
// 55 秒的来源：服务端 120 秒无心跳算离线；后台「验证限制」开启后同一机器码冷却 49 秒；
// 55 秒既大于 49 秒冷却，又给 120 秒阈值留出约一次失败重试的余量。
public class Heartbeat {

    static final String CARD = "TEST-CARD-0001";
    static final int INTERVAL = 55;          // 秒
    static final int[] BACKOFF = {5, 15, 30}; // 失败后的等待序列
    static final int MAX_FAILS = 5;          // 连续失败上限

    /** 发一次心跳并完成验签、时间窗与 nonce 回带校验。 */
    static String beat(String card) throws Exception {
        String mac = Verify.machineCode();
        var req = Verify.buildUrl(card, mac, false, "java"); // 心跳不带 _core / _lang
        String body = Verify.fetchBody(req.url());
        var p = Verify.parseResponse(body);
        Verify.verifySignature(card, p);   // 先验签
        Verify.checkWindow(p.ts());
        if (!Verify.hasNonce(p.data(), req.nonce())) {
            throw new IllegalStateException("响应与本次请求不匹配（疑似重放）");
        }
        return p.data();
    }

    static void lost(String msg) {
        System.out.println("【授权失效】" + msg);
        System.exit(1);
    }

    public static void main(String[] args) {
        String card = CARD;
        int fails = 0;

        while (true) {
            int wait = INTERVAL;
            try {
                String data = beat(card);
                String[] parts = data.split("\\|", -1);
                if ("ok".equals(parts[0])) {
                    fails = 0;
                } else if ("error".equals(parts[0])) {
                    String code = parts.length > 1 ? parts[1] : "unknown";
                    if ("too_frequent".equals(code)) {
                        // 频率保护属于临时失败：等下一个正常周期再试，不累计失败次数
                        System.out.println("【提示】心跳过于频繁，将在下一周期重试");
                        wait = INTERVAL;
                    } else {
                        // 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
                        lost("授权已失效（" + code + "），请检查卡密状态");
                        return;
                    }
                } else {
                    lost("未知响应：" + Verify.peek(data));
                    return;
                }
            } catch (Exception e) {
                fails++;
                wait = BACKOFF[Math.min(fails - 1, BACKOFF.length - 1)];

                // 第 1 次失败只提示，不拦功能；第 3 次开始提示要拦
                if (fails == 1) {
                    System.out.println("【提示】网络连接不稳定，正在重试…");
                } else if (fails >= 3) {
                    System.out.println("【提示】网络连接失败，请检查网络后重试");
                }

                if (fails >= MAX_FAILS) {
                    lost("无法连接验证服务器（连续 " + fails + " 次失败）");
                    return;
                }
            }

            try {
                Thread.sleep(wait * 1000L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
