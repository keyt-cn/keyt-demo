<?php
/**
 * 卡密通（keyt.cn）PHP 服务端算法调用示例
 * ========================================
 *
 * 后台「服务端算法」页上传一个纯计算函数（入口固定 function ktr_algo($input, $ctx)）。
 * 调用时客户端只发 input、收结果，算法代码永远不下发。
 *
 * 协议（POST JSON）：
 *   POST https://www.keyt.cn/kami/<USER_ID>/algo_api.php
 *   Content-Type: application/json
 *   {"app":"应用名","card":"卡密","mac":"机器码","_n":"32位随机串","_t":Unix秒,"input":任意JSON}
 *
 * 成功响应：
 *   {"ok":true,"result":<结果>,"result_b64":"<结果 JSON 文本的 Base64>",
 *    "n":"<原样回显 _n>","ts":Unix秒,"alg":"RS256","rsa":"<Base64 签名>"}
 * 失败响应：
 *   {"ok":false,"code":"<错误码>","msg":"<说明>"}
 *
 * 必须验签后才使用结果：
 *   1) ok === true、alg == "RS256"、rsa 非空；
 *   2) n 与本次 _n 一致，|本机时间 - ts| <= 600；
 *   3) 签名原文（7 段，用 | 连接）：
 *        <USER_ID>|<APP_NAME>|<卡密>|algo|<本次 _n>|<响应 ts>|<result_b64>
 *      用平台 RSA 公钥（PKCS#1 v1.5 + SHA-256）验签，Base64 解码后应为 256 字节；
 *   4) 验签通过后，Base64 解码 result_b64 得到结果 JSON 文本——不要直接信任未验签的 result。
 *
 * 限制：同一卡密基础 30 次/分钟；不绑定卡按在线上限（max_online）放大，封顶 300 次/分钟；
 *       同一 IP 300 次/分钟；后台「限流白名单」内的账号豁免次数限流；
 *       单次执行 CPU <= 2 秒、内存 64MB、输入 <= 16KB、输出 <= 64KB；调用不扣卡密时长、不计心跳。
 *
 * 运行：php examples/php/algo_call.php
 * 依赖同目录的 verify.php（curl + openssl）。
 */

declare(strict_types=1);

require_once __DIR__ . '/verify.php';

const KEYT_ALGO_CARD = 'TEST-CARD-0001';
const KEYT_ALGO_MAC  = 'A1B2C3D4E5F6MAC';
const KEYT_ALGO_TIMEOUT = 15;

/**
 * 调用服务端算法。
 *
 * @param mixed $input 任意可 JSON 序列化的数据（<= 16KB）
 * @return array{0:bool, 1:mixed}  [true, 结果对象] 或 [false, 错误提示]
 */
function keyt_algo_call($input, string $card = KEYT_ALGO_CARD, string $mac = KEYT_ALGO_MAC): array
{
    $nonce = bin2hex(random_bytes(16));
    $payload = [
        'app'   => KEYT_APP_NAME,
        'card'  => $card,
        'mac'   => $mac,
        '_n'    => $nonce,
        '_t'    => time(),
        'input' => $input,
    ];
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        return [false, '请求 JSON 编码失败：' . json_last_error_msg()];
    }

    $url = KEYT_API_BASE . '/' . KEYT_USER_ID . '/algo_api.php';
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $json,
        CURLOPT_TIMEOUT        => KEYT_ALGO_TIMEOUT,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'Accept: application/json',
            'User-Agent: KeytAlgoDemo/1.0 (PHP)',
        ],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $body = curl_exec($ch);
    if ($body === false) {
        $err = curl_error($ch);
        curl_close($ch);
        return [false, '网络连接失败：' . $err];
    }
    $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    $j = json_decode((string)$body, true);
    if (!is_array($j)) {
        return [false, 'HTTP ' . $httpCode . '：响应不是合法 JSON：' . substr((string)$body, 0, 160)];
    }

    if (($j['ok'] ?? false) !== true) {
        $code = (string)($j['code'] ?? 'unknown');
        $msg  = (string)($j['msg'] ?? '');
        return [false, '算法调用失败（' . $code . '）：' . $msg];
    }

    // ---- 以下校验任何一步不通过，都不要使用结果 ----
    if (!hash_equals($nonce, (string)($j['n'] ?? ''))) {
        return [false, '响应 n 与本次请求不一致（疑似重放）'];
    }

    $tsRaw = $j['ts'] ?? null;
    if (!is_int($tsRaw) && !(is_string($tsRaw) && ctype_digit($tsRaw))) {
        return [false, '响应 ts 非法'];
    }
    $ts = (int)$tsRaw;
    if (abs(time() - $ts) > KEYT_WINDOW) {
        return [false, '响应时间戳与本机相差超过 600 秒，请校准系统时间'];
    }

    if (($j['alg'] ?? '') !== 'RS256' || empty($j['rsa'])) {
        return [false, '响应缺少 RSA 签名（alg/rsa）'];
    }
    $resultB64 = (string)($j['result_b64'] ?? '');

    $sig = base64_decode((string)$j['rsa'], true);
    if ($sig === false) {
        return [false, 'RSA 签名不是合法 Base64'];
    }
    if (strlen($sig) !== 256) {
        return [false, 'RSA 签名长度异常：' . strlen($sig) . ' 字节（应为 256）'];
    }

    $raw = KEYT_USER_ID . '|' . KEYT_APP_NAME . '|' . $card . '|algo|' . $nonce . '|' . $ts . '|' . $resultB64;
    $verified = openssl_verify($raw, $sig, KEYT_PUBLIC_KEY, OPENSSL_ALGO_SHA256);
    if ($verified !== 1) {
        return [false, '算法结果验签失败：响应可能被篡改，或账号/应用名不匹配'];
    }

    // 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
    $resultJson = base64_decode($resultB64, true);
    if ($resultJson === false) {
        return [false, 'result_b64 不是合法 Base64'];
    }
    $result = json_decode($resultJson, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return [false, 'result_b64 解码后不是合法 JSON：' . json_last_error_msg()];
    }
    return [true, $result];
}

if (PHP_SAPI === 'cli'
    && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    [$ok, $data] = keyt_algo_call(['hello' => 'world']);
    if ($ok) {
        echo '算法返回：' . json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
        exit(0);
    }
    fwrite(STDERR, '失败：' . (string)$data . PHP_EOL);
    exit(1);
}
