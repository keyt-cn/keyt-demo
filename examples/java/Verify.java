// 卡密通（keyt.cn）Java 验证示例
// 要求：JDK 11+（用到 java.net.http.HttpClient）
//
// 编译运行：
//     javac -encoding UTF-8 examples/java/Verify.java
//     java Verify
//
// 说明：网络验证必须联网；客户端只存卡密，不缓存验证结果。

import java.net.NetworkInterface;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

public class Verify {

    // ------------------------------------------------------------ 配置

    static final String USER_ID  = "your_account_id";
    static final String APP_NAME = "your_app_name";
    static final String TEST_CARD = "TEST-CARD-0001";
    static final String API_BASE = "https://www.keyt.cn/kami";
    static final int    WINDOW   = 600;

    // 平台 RSA 公钥（PEM）。从后台或对接包复制，首尾行与换行要完整。
    static final String PUBLIC_KEY_PEM = """
            -----BEGIN PUBLIC KEY-----
            在此粘贴平台 RSA 公钥（2048 位）
            -----END PUBLIC KEY-----
            """;

    static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    // ------------------------------------------------------------ 机器码

    /**
     * 12 位大写十六进制 + MAC 后缀，例如 A1B2C3D4E5F6MAC。
     * 漏掉 MAC 后缀是最常见的 device_mismatch 原因。
     */
    static String machineCode() throws Exception {
        var ifaces = Collections.list(NetworkInterface.getNetworkInterfaces());
        for (var ni : ifaces) {
            if (ni.isLoopback() || !ni.isUp()) continue;

            byte[] mac = ni.getHardwareAddress();
            if (mac == null || mac.length != 6) continue;

            var sb = new StringBuilder(15);
            for (byte b : mac) sb.append(String.format("%02X", b));
            return sb + "MAC";
        }
        throw new IllegalStateException("无法获取网卡物理地址");
    }

    // ------------------------------------------------------------ 请求

    static String buildUrl(String card, String mac, boolean wantCore, String lang) throws Exception {
        var now = ZonedDateTime.now();
        var ts = now.format(DateTimeFormatter.ofPattern("yyyyMMddHHmmss")); // 14 位

        var q = new StringBuilder();
        q.append("card=").append(URLEncoder.encode(card, StandardCharsets.UTF_8));
        q.append("&mac=").append(URLEncoder.encode(mac, StandardCharsets.UTF_8));
        q.append("&app=").append(URLEncoder.encode(APP_NAME, StandardCharsets.UTF_8));
        q.append("&heart=1");
        q.append("&t=").append(ts);
        q.append("&_t=").append(now.toEpochSecond());                       // 10 位
        q.append("&_n=").append(UUID.randomUUID().toString().replace("-", "")); // 每次都要换

        if (wantCore) {
            q.append("&_core=1&_lang=").append(URLEncoder.encode(lang, StandardCharsets.UTF_8));
        }
        return API_BASE + "/" + USER_ID + "/check.php?" + q;
    }

    static String fetchBody(String url) throws Exception {
        var req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(8))
                .header("X-Kami-SigVer", "2")   // 少了它响应不带 rsa 段
                .GET()
                .build();

        var resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("HTTP " + resp.statusCode());
        }
        return resp.body();
    }

    // ------------------------------------------------------------ 解析与验签

    record Parsed(String data, String ts, String rsaB64) {}

    static Parsed parseResponse(String body) {
        // <data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
        String[] parts = body.trim().split("\\|");
        if (parts.length < 5) {
            throw new IllegalStateException("响应段数异常（" + parts.length + " 段）：" + peek(body));
        }

        String rsa = null;
        for (int i = 2; i < parts.length; i++) {
            if (parts[i].startsWith("rsa=")) rsa = parts[i].substring(4);
        }
        if (rsa == null || rsa.isEmpty()) {
            throw new IllegalStateException("响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）");
        }
        return new Parsed(parts[0], parts[1], rsa);
    }

    static void verifySignature(String card, Parsed p) throws Exception {
        // 签名原文固定五段，只用值，顺序不可换
        String raw = USER_ID + "|" + APP_NAME + "|" + card + "|" + p.data() + "|" + p.ts();
        byte[] sig = Base64.getDecoder().decode(p.rsaB64());

        if (sig.length != 256) {
            throw new IllegalStateException("签名长度 " + sig.length + " 字节，RSA-2048 应为 256");
        }

        String b64 = PUBLIC_KEY_PEM
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        PublicKey pub = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));

        // SHA256withRSA 即 PKCS#1 v1.5 填充（不是 PSS）
        var s = Signature.getInstance("SHA256withRSA");
        s.initVerify(pub);
        s.update(raw.getBytes(StandardCharsets.UTF_8));

        if (!s.verify(sig)) {
            throw new IllegalStateException("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配");
        }
    }

    static void checkWindow(String ts) {
        long drift = Math.abs(ZonedDateTime.now().toEpochSecond() - Long.parseLong(ts));
        if (drift > WINDOW) {
            throw new IllegalStateException("时间偏差 " + drift + " 秒，请校准系统时间");
        }
    }

    // ------------------------------------------------------------ 错误码

    static final Map<String, String[]> ERRORS = new HashMap<>();
    static {
        ERRORS.put("empty_card",           new String[]{"请输入卡密", "input"});
        ERRORS.put("invalid_card",         new String[]{"卡密格式不正确，请检查后重新输入", "input"});
        ERRORS.put("card_not_found",       new String[]{"卡密不存在，请核对后重试", "input"});
        ERRORS.put("expired",              new String[]{"卡密已到期，续费后可继续使用", "renew"});
        ERRORS.put("too_frequent",         new String[]{"操作太频繁，请稍后再试", "cooldown"});
        ERRORS.put("device_mismatch",      new String[]{"这台设备未授权，请联系客服解绑", "support"});
        ERRORS.put("online_limit_reached", new String[]{"已在其他设备登录，请先退出或联系客服", "support"});
        ERRORS.put("banned",               new String[]{"该卡密已被停用，请联系客服", "support"});
        ERRORS.put("trial_used",           new String[]{"本机已使用过试用，购买后即可继续使用", "renew"});
        ERRORS.put("trial_no_mac",         new String[]{"无法识别这台设备，请联系客服协助开通试用", "support"});
        ERRORS.put("system_locked",        new String[]{"服务暂时不可用，请稍后重试", "retry"});
    }

    // ------------------------------------------------------------ 主流程

    static boolean verify(String card) {
        String mac;
        try {
            mac = machineCode();
        } catch (Exception e) {
            System.out.println("无法识别这台设备，请联系客服协助开通");
            return false;
        }

        String body;
        try {
            body = fetchBody(buildUrl(card, mac, false, "java"));
        } catch (Exception e) {
            System.out.println("网络连接失败：" + e.getMessage() + "，请检查网络后重试");
            return false;
        }

        Parsed p;
        try {
            p = parseResponse(body);
            verifySignature(card, p);   // 先验签
            checkWindow(p.ts());
        } catch (Exception e) {
            System.out.println("响应校验失败：" + e.getMessage());
            return false;
        }

        if ("ok".equals(p.data())) {
            System.out.println("授权成功");
            return true;
        }

        if (p.data().startsWith("error|")) {
            String code = p.data().substring(6);
            String[] e = ERRORS.get(code);
            if (e == null) {
                System.out.println("未知错误（" + code + "），机器码：" + mac);
                return false;
            }
            System.out.println("support".equals(e[1]) ? e[0] + "\n机器码：" + mac : e[0]);
            return false;
        }

        System.out.println("未知响应：" + peek(p.data()));
        return false;
    }

    static String peek(String s) {
        return s.length() > 80 ? s.substring(0, 80) + "…" : s;
    }

    public static void main(String[] args) {
        System.exit(verify(TEST_CARD) ? 0 : 1);
    }
}