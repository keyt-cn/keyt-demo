// 卡密通（keyt.cn）Java 自助解绑示例
// 要求：JDK 17+
//
// 编译运行（与 Verify.java 同目录一起编译）：
//     javac -encoding UTF-8 examples/java/*.java
//     java SelfUnbind
//
// 说明：用户换设备时调用 act=self_unbind 解除卡密绑定，随后可在新设备重新验证。
//   GET check.php?act=self_unbind&card=&mac=&app=&_t=&_n=
//   请求头 X-Kami-SigVer: 2；响应与验证接口同一套签名，必须验签 + 时间窗 + n= 回带校验。
//   成功响应是 ok|解绑成功，...（不是 ok|valid/ok|activate），判断第一段为 ok 即成功。
//   是否开启/扣费/每日次数由开发者后台配置；客户端只展示服务端返回文案。

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

public class SelfUnbind {

    static final String CARD = "TEST-CARD-0001";
    static final int TIME_WINDOW = 600;

    static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    static final Map<String, String> UNBIND_ERRORS = new HashMap<>();
    static {
        UNBIND_ERRORS.put("unbind_disabled", "该卡密未开启自助解绑，请联系管理员在后台开启（机器码：%s）");
        UNBIND_ERRORS.put("not_bound", "当前卡密没有绑定设备，无需解绑，请直接验证");
        UNBIND_ERRORS.put("not_activated", "卡密尚未激活，请先验证/激活后再解绑");
        UNBIND_ERRORS.put("card_not_found", "卡密不存在，请核对后重试");
        UNBIND_ERRORS.put("missing_params", "请求参数不完整，请检查卡密、机器码与应用名");
        UNBIND_ERRORS.put("app_not_found", "应用不存在，请核对账号标识与应用名");
        UNBIND_ERRORS.put("config_error", "应用配置缺失，请联系管理员");
        UNBIND_ERRORS.put("expired", "卡密已过期，无法解绑");
    }

    /** 调用自助解绑。返回 (是否成功, 提示文案)。 */
    static Object[] selfUnbind(String card, String mac) {
        String nonce = UUID.randomUUID().toString().replace("-", "");
        Map<String, String> q = new java.util.LinkedHashMap<>();
        q.put("act", "self_unbind");
        q.put("card", card);
        q.put("mac", mac);
        q.put("app", Verify.APP_NAME);
        q.put("_t", String.valueOf(Instant.now().getEpochSecond()));
        q.put("_n", nonce);

        StringBuilder qs = new StringBuilder();
        for (var e : q.entrySet()) {
            if (qs.length() > 0) qs.append('&');
            qs.append(e.getKey()).append('=').append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        String url = Verify.API_BASE + "/" + Verify.USER_ID + "/check.php?" + qs;

        String body;
        try {
            var req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(15))
                    .header("X-Kami-SigVer", "2") // 少了它响应不带 rsa 段
                    .GET()
                    .build();
            var resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() != 200) {
                return new Object[]{false, "HTTP " + resp.statusCode()};
            }
            body = resp.body();
        } catch (Exception e) {
            return new Object[]{false, "网络连接失败：" + e.getMessage() + "，请稍后重试"};
        }

        Verify.Parsed p;
        try {
            p = Verify.parseResponse(body);
            Verify.verifySignature(card, p);   // 先验签
            Verify.checkWindow(p.ts());
            if (!Verify.hasNonce(p.data(), nonce)) {
                return new Object[]{false, "响应与本次请求不匹配（疑似重放），请重试"};
            }
        } catch (Exception e) {
            return new Object[]{false, "响应校验失败：" + e.getMessage()};
        }

        String[] parts = p.data().split("\\|", -1);
        if ("ok".equals(parts[0])) {
            String msg = parts.length > 1 && !parts[1].isEmpty() ? parts[1] : "解绑成功";
            return new Object[]{true, msg};
        }
        if ("error".equals(parts[0])) {
            String code = parts.length > 1 ? parts[1] : "unknown";
            String mapped = UNBIND_ERRORS.get(code);
            if (mapped != null) {
                return new Object[]{false, mapped.contains("%s") ? String.format(mapped, mac) : mapped};
            }
            // 服务端直接返回的中文提示（每日次数上限/剩余时长不足等）原样展示
            return new Object[]{false, code};
        }
        return new Object[]{false, "未知响应：" + Verify.peek(p.data())};
    }

    public static void main(String[] args) {
        String mac;
        try {
            mac = Verify.machineCode();
        } catch (Exception e) {
            System.out.println("解绑失败：无法获取机器码：" + e.getMessage());
            System.exit(1);
            return;
        }

        Object[] r = selfUnbind(CARD, mac);
        boolean ok = Boolean.TRUE.equals(r[0]);
        System.out.println((ok ? "解绑成功：" : "解绑失败：") + r[1]);
        if (!ok) System.exit(1);
    }
}
