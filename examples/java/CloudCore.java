// 卡密通（keyt.cn）Java 云端核心下发示例
// 要求：JDK 17+
//
// 编译运行（与 Verify.java 同目录一起编译）：
//     javac -encoding UTF-8 examples/java/*.java
//     java CloudCore
//
// 响应中的业务数据 data 形如：
//     ok|valid|30|43200|n=<nonce>|core=<base64>|core_lang=java|core_sha=<sha256>
//   core=（必填）：核心内容 Base64（后台选「Java (.jar / .class)」上传的 .jar / .class 字节）
//   core_lang=：语言标识，必须与请求的 _lang 一致
//   core_sha=：core 解码后原始字节的 SHA-256（hex），用于完整性核对
//
// 限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
//
// 核心约定入口：com.example.KrtCore.entry(String)（按你上传的核心实际入口修改下面两个常量）。
// 注意：本示例按后台约定把 .jar 字节写入临时文件后 URLClassLoader 加载，用完即删；
//       若你上传的是单个 .class，请按类名放好包路径或用自定义 ClassLoader 从内存加载。

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;

public class CloudCore {

    static final String CARD = "TEST-CARD-0001";
    static final String LANG = "java";

    // 改成你上传核心的约定入口类与静态方法（见 docs/给AI的任务书.txt 3.2.3）
    static final String CORE_CLASS = "com.example.KrtCore";
    static final String CORE_METHOD = "entry";

    public static void main(String[] args) {
        int rc = run();
        if (rc != 0) System.exit(rc);
    }

    static int run() {
        String mac;
        try {
            mac = Verify.machineCode();
        } catch (Exception e) {
            System.out.println("无法识别这台设备，请联系客服协助开通");
            return 1;
        }

        String body;
        String nonce;
        try {
            // 首次验证直接带 _core=1：验证成功时核心随同一条响应一起下发（只发一次请求）
            var req = Verify.buildUrl(CARD, mac, true, LANG);
            nonce = req.nonce();
            body = Verify.fetchBody(req.url());
        } catch (Exception e) {
            System.out.println("网络连接失败：" + e.getMessage());
            return 1;
        }

        Verify.Parsed p;
        try {
            p = Verify.parseResponse(body);
            Verify.verifySignature(CARD, p);   // 先验签，再解析 data
            Verify.checkWindow(p.ts());
            if (!Verify.hasNonce(p.data(), nonce)) {
                throw new IllegalStateException("响应与本次请求不匹配（疑似重放）");
            }
        } catch (Exception e) {
            System.out.println("响应校验失败：" + e.getMessage());
            return 1;
        }

        String[] parts = p.data().split("\\|", -1);
        if (!"ok".equals(parts[0])) {
            System.out.println("验证未通过：" + (parts.length > 1 ? parts[1] : "unknown"));
            return 1;
        }

        String coreB64 = "";
        String coreLang = "";
        String coreSha = "";
        for (String seg : parts) {
            if (seg.startsWith("core=")) coreB64 = seg.substring(5);
            else if (seg.startsWith("core_lang=")) coreLang = seg.substring(10);
            else if (seg.startsWith("core_sha=")) coreSha = seg.substring(9);
        }

        if (coreB64.isEmpty()) {
            // 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
            System.out.println("未取到核心内容：请确认后台已为当前应用上传 java 核心（或稍等几秒重试）");
            return 1;
        }

        byte[] raw;
        String actualSha;
        try {
            raw = Base64.getDecoder().decode(coreB64);
            actualSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (Exception e) {
            System.out.println("核心提取失败：core 不是合法 Base64 或 SHA-256 计算失败");
            return 1;
        }

        if (!coreLang.isEmpty() && !LANG.equals(coreLang)) {
            System.out.println("核心提取失败：核心语言不匹配（请求 " + LANG + "，服务端返回 " + coreLang + "）");
            return 1;
        }
        if (!coreSha.isEmpty() && !actualSha.equalsIgnoreCase(coreSha)) {
            System.out.println("核心提取失败：核心完整性校验失败（core_sha 不一致）");
            return 1;
        }

        // ---- 加载执行核心（临时 .jar，用完即删）----
        Path tmpJar = null;
        try {
            tmpJar = Files.createTempFile("keyt_core_", ".jar");
            Files.write(tmpJar, raw);

            try (URLClassLoader loader = new URLClassLoader(
                    new URL[]{tmpJar.toUri().toURL()}, CloudCore.class.getClassLoader())) {
                Class<?> cls = Class.forName(CORE_CLASS, true, loader);
                var method = cls.getMethod(CORE_METHOD, String.class);
                Object result = method.invoke(null, "hello");
                System.out.println("核心执行结果：" + result);
                return 0;
            }
        } catch (ClassNotFoundException e) {
            System.out.println("核心加载失败：找不到入口类 " + CORE_CLASS + "（请按你上传核心的入口类修改 CORE_CLASS）");
            return 1;
        } catch (Exception e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            System.out.println("核心执行失败：" + cause);
            return 1;
        } finally {
            if (tmpJar != null) {
                try {
                    Files.deleteIfExists(tmpJar);
                } catch (Exception ignored) {
                }
            }
        }
    }
}
