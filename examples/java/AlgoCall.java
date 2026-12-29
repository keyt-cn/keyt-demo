// 卡密通（keyt.cn）Java 服务端算法调用示例
// 要求：JDK 17+（HttpClient、var、文本块）
//
// 编译运行（与 Verify.java 同目录一起编译）：
//     javac -encoding UTF-8 examples/java/*.java
//     java AlgoCall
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

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class AlgoCall {

    static final String CARD = "TEST-CARD-0001";
    static final int TIME_WINDOW = 600;

    static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    // ------------------------------------------------------------ 验签

    static void verifyRsa(String raw, byte[] sig) throws Exception {
        if (sig.length != 256) {
            throw new SecurityException("RSA 签名长度异常：" + sig.length + " 字节（应为 256）");
        }
        String b64 = Verify.PUBLIC_KEY_PEM
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        PublicKey pub = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));

        // SHA256withRSA 即 PKCS#1 v1.5 填充（不是 PSS）
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initVerify(pub);
        s.update(raw.getBytes(StandardCharsets.UTF_8));
        if (!s.verify(sig)) {
            throw new SecurityException("算法结果验签失败：响应可能被篡改，或账号/应用名不匹配");
        }
    }

    // ------------------------------------------------------------ 调用

    /** 调用服务端算法。成功返回结果对象；失败抛出带原因的异常。 */
    static Object callAlgo(Object input, String card, String mac) throws Exception {
        String nonce = UUID.randomUUID().toString().replace("-", "");

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("app", Verify.APP_NAME);
        payload.put("card", card);
        payload.put("mac", mac);
        payload.put("_n", nonce);
        payload.put("_t", Instant.now().getEpochSecond());
        payload.put("input", input);

        String url = Verify.API_BASE + "/" + Verify.USER_ID + "/algo_api.php";
        var req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("User-Agent", "KeytAlgoDemo/1.0 (Java)")
                .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(payload), StandardCharsets.UTF_8))
                .build();

        var resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        Object parsed;
        try {
            parsed = Json.parse(resp.body());
        } catch (RuntimeException e) {
            throw new IllegalStateException("HTTP " + resp.statusCode() + "：响应不是合法 JSON：" + peek(resp.body()));
        }
        if (!(parsed instanceof Map)) {
            throw new IllegalStateException("HTTP " + resp.statusCode() + "：响应不是 JSON 对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> j = (Map<String, Object>) parsed;

        if (!Boolean.TRUE.equals(j.get("ok"))) {
            throw new IllegalStateException("算法调用失败（" + str(j.get("code"), "unknown")
                    + "）：" + str(j.get("msg"), ""));
        }

        // ---- 以下校验任何一步不通过，都不要使用结果 ----
        if (!nonce.equals(j.get("n"))) {
            throw new IllegalStateException("响应 n 与本次请求不一致（疑似重放）");
        }

        long ts;
        Object tsObj = j.get("ts");
        if (tsObj instanceof Number) {
            ts = ((Number) tsObj).longValue();
        } else if (tsObj instanceof String && ((String) tsObj).matches("\\d+")) {
            ts = Long.parseLong((String) tsObj);
        } else {
            throw new IllegalStateException("响应 ts 非法");
        }
        if (Math.abs(Instant.now().getEpochSecond() - ts) > TIME_WINDOW) {
            throw new IllegalStateException("响应时间戳与本机相差超过 600 秒，请校准系统时间");
        }

        if (!"RS256".equals(j.get("alg")) || !(j.get("rsa") instanceof String)
                || ((String) j.get("rsa")).isEmpty()) {
            throw new IllegalStateException("响应缺少 RSA 签名（alg/rsa）");
        }

        String resultB64 = str(j.get("result_b64"), "");
        byte[] sig = Base64.getDecoder().decode((String) j.get("rsa"));
        String raw = Verify.USER_ID + "|" + Verify.APP_NAME + "|" + card + "|algo|"
                + nonce + "|" + ts + "|" + resultB64;
        verifyRsa(raw, sig);

        // 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
        String resultJson = new String(Base64.getDecoder().decode(resultB64), StandardCharsets.UTF_8);
        return Json.parse(resultJson);
    }

    static String str(Object v, String fallback) {
        return v == null ? fallback : String.valueOf(v);
    }

    static String peek(String s) {
        return s.length() > 160 ? s.substring(0, 160) + "…" : s;
    }

    public static void main(String[] args) {
        String mac;
        try {
            mac = Verify.machineCode();
        } catch (Exception e) {
            System.out.println("失败：无法获取机器码：" + e.getMessage());
            System.exit(1);
            return;
        }

        Map<String, Object> input = new LinkedHashMap<>();
        input.put("hello", "world");
        try {
            Object result = callAlgo(input, CARD, mac);
            System.out.println("算法返回：" + Json.stringify(result));
        } catch (Exception e) {
            System.out.println("失败：" + e.getMessage());
            System.exit(1);
        }
    }

    // ------------------------------------------------------------ 极简 JSON（生产项目可换成 Jackson / Gson）

    static final class Json {
        static String stringify(Object v) {
            StringBuilder sb = new StringBuilder();
            write(sb, v);
            return sb.toString();
        }

        static void write(StringBuilder sb, Object v) {
            if (v == null) {
                sb.append("null");
            } else if (v instanceof String) {
                quote(sb, (String) v);
            } else if (v instanceof Boolean || v instanceof Number) {
                sb.append(v.toString());
            } else if (v instanceof Map) {
                sb.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                    if (!first) sb.append(',');
                    first = false;
                    quote(sb, String.valueOf(e.getKey()));
                    sb.append(':');
                    write(sb, e.getValue());
                }
                sb.append('}');
            } else if (v instanceof Iterable) {
                sb.append('[');
                boolean first = true;
                for (Object o : (Iterable<?>) v) {
                    if (!first) sb.append(',');
                    first = false;
                    write(sb, o);
                }
                sb.append(']');
            } else {
                quote(sb, String.valueOf(v));
            }
        }

        static void quote(StringBuilder sb, String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                }
            }
            sb.append('"');
        }

        static Object parse(String text) {
            Parser p = new Parser(text);
            Object v = p.value();
            p.ws();
            if (p.i != p.s.length()) {
                throw new IllegalArgumentException("JSON 末尾有多余内容");
            }
            return v;
        }

        static final class Parser {
            final String s;
            int i = 0;

            Parser(String s) {
                this.s = s;
            }

            void ws() {
                while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
            }

            char peek() {
                if (i >= s.length()) throw new IllegalArgumentException("JSON 意外结束");
                return s.charAt(i);
            }

            Object value() {
                ws();
                char c = peek();
                if (c == '{') return object();
                if (c == '[') return array();
                if (c == '"') return string();
                if (c == 't') { expect("true"); return Boolean.TRUE; }
                if (c == 'f') { expect("false"); return Boolean.FALSE; }
                if (c == 'n') { expect("null"); return null; }
                if (c == '-' || (c >= '0' && c <= '9')) return number();
                throw new IllegalArgumentException("JSON 字符非法：" + c);
            }

            void expect(String lit) {
                if (!s.startsWith(lit, i)) throw new IllegalArgumentException("JSON 解析失败");
                i += lit.length();
            }

            Map<String, Object> object() {
                i++; // {
                Map<String, Object> m = new LinkedHashMap<>();
                ws();
                if (peek() == '}') { i++; return m; }
                while (true) {
                    ws();
                    if (peek() != '"') throw new IllegalArgumentException("JSON 对象的 key 必须是字符串");
                    String k = string();
                    ws();
                    if (peek() != ':') throw new IllegalArgumentException("JSON 缺少冒号");
                    i++;
                    m.put(k, value());
                    ws();
                    char c = peek();
                    if (c == '}') { i++; return m; }
                    if (c != ',') throw new IllegalArgumentException("JSON 对象缺少逗号");
                    i++;
                }
            }

            List<Object> array() {
                i++; // [
                List<Object> a = new ArrayList<>();
                ws();
                if (peek() == ']') { i++; return a; }
                while (true) {
                    a.add(value());
                    ws();
                    char c = peek();
                    if (c == ']') { i++; return a; }
                    if (c != ',') throw new IllegalArgumentException("JSON 数组缺少逗号");
                    i++;
                }
            }

            String string() {
                i++; // "
                StringBuilder sb = new StringBuilder();
                while (true) {
                    char c = peek();
                    i++;
                    if (c == '"') return sb.toString();
                    if (c == '\\') {
                        char e = peek();
                        i++;
                        switch (e) {
                            case '"': sb.append('"'); break;
                            case '\\': sb.append('\\'); break;
                            case '/': sb.append('/'); break;
                            case 'b': sb.append('\b'); break;
                            case 'f': sb.append('\f'); break;
                            case 'n': sb.append('\n'); break;
                            case 'r': sb.append('\r'); break;
                            case 't': sb.append('\t'); break;
                            case 'u':
                                if (i + 4 > s.length()) throw new IllegalArgumentException("JSON \\u 转义不完整");
                                sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                                i += 4;
                                break;
                            default: throw new IllegalArgumentException("JSON 转义字符非法：" + e);
                        }
                    } else if (c < 0x20) {
                        throw new IllegalArgumentException("JSON 字符串含未转义控制字符");
                    } else {
                        sb.append(c);
                    }
                }
            }

            Object number() {
                int start = i;
                if (s.charAt(i) == '-') i++;
                while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
                boolean isFloat = false;
                if (i < s.length() && s.charAt(i) == '.') {
                    isFloat = true;
                    i++;
                    while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
                }
                if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                    isFloat = true;
                    i++;
                    if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                    while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
                }
                String num = s.substring(start, i);
                try {
                    return isFloat ? (Object) Double.parseDouble(num) : (Object) Long.parseLong(num);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("JSON 数字非法：" + num);
                }
            }
        }
    }
}
