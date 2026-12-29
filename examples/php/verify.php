<?php
/**
 * 卡密通（keyt.cn）PHP 验证示例
 * ==============================
 *
 * 两种场景：
 *   A. 网站后台校验用户输入的卡密（最常见）
 *   B. 桌面软件的配套服务端代验
 *
 * 关键原则：网页上的验证必须在服务端做。
 * 前端的 JS 和公钥都能被改，放前端验签等于没验。
 *
 * 要求：PHP 7.4+，开启 curl 与 openssl 扩展。
 */

declare(strict_types=1);

const KEYT_USER_ID  = 'your_account_id';
const KEYT_APP_NAME = 'your_app_name';
const KEYT_API_BASE = 'https://www.keyt.cn/kami';
const KEYT_TIMEOUT  = 8;
const KEYT_WINDOW   = 600;

/** 平台 RSA 公钥（PEM）。从后台或对接包复制，注意首尾行与换行完整。 */
const KEYT_PUBLIC_KEY = <<<PEM
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----
PEM;

/**
 * 网站场景的「机器码」。
 *
 * 说明：MAC 机器码只适用于桌面软件。网站没有 MAC 可读，
 * 一般用「账号 + 首次绑定的设备标识」或服务端 IP 作为绑定维度。
 * 这里给一个务实的写法：由前端生成并持久化在 localStorage 的设备标识，
 * 或者按业务改成用户的 openid / uid。
 */
function website_device_id(string $fallbackIp = ''): string
{
    // 生产环境建议：登录用户的唯一标识（uid / 用户名），而不是 IP（会变）
    return strtoupper(substr(hash('sha256', $fallbackIp ?: ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0')), 0, 12)) . 'MAC';
}

/** 组装请求 URL（同时返回本次 _n，用于响应回带校验）。 */
function build_url(string $card, string $mac, bool $wantCore = false, string $lang = 'php'): array
{
    $nonce  = bin2hex(random_bytes(16)); // 每次请求都要换
    $params = [
        'card'  => $card,
        'mac'   => $mac,
        'app'   => KEYT_APP_NAME,
        'heart' => '1',
        't'     => date('YmdHis'),          // 14 位
        '_t'    => (string) time(),         // 10 位
        '_n'    => $nonce,
    ];
    if ($wantCore) {
        $params['_core'] = '1';
        $params['_lang'] = $lang;
    }
    $url = KEYT_API_BASE . '/' . KEYT_USER_ID . '/check.php?' . http_build_query($params);
    return [$url, $nonce];
}

/** 发请求。超时必须设，否则服务端卡住会拖死你的页面。 */
function fetch_body(string $url): string
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => KEYT_TIMEOUT,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_HTTPHEADER     => ['X-Kami-SigVer: 2'],   // 少了它响应不带 rsa 段
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $body = curl_exec($ch);
    if ($body === false) {
        $err = curl_error($ch);
        curl_close($ch);
        throw new RuntimeException('网络连接失败：' . $err);
    }
    curl_close($ch);
    return (string) $body;
}

/**
 * 解析响应：<data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
 *
 * 注意：data 本身也可能含竖线，例如：
 *   ok|valid|30|43200|n=<nonce>
 *   ok|permanent|n=<nonce>
 *   error|card_not_found|n=<nonce>
 * 不能直接 explode('|') 取 [0] 和 [1]。先按 "|sign=" 切掉尾部，
 * 再从左侧最后一个 "|" 拆出 ts，前面全部是 data。
 */
function parse_response(string $body): array
{
    $body    = trim($body);
    $signPos = strpos($body, '|sign=');
    if ($signPos === false) {
        throw new RuntimeException('响应缺少 sign 段：' . substr($body, 0, 120));
    }
    $head = substr($body, 0, $signPos);
    $sep  = strrpos($head, '|');
    if ($sep === false) {
        throw new RuntimeException('响应缺少时间戳段：' . substr($body, 0, 120));
    }
    $data = substr($head, 0, $sep);
    $ts   = substr($head, $sep + 1);
    if (!ctype_digit($ts)) {
        throw new RuntimeException('响应时间戳非法：' . $ts);
    }

    $rsa = '';
    $md5 = '';
    foreach (explode('|', substr($body, $signPos + 1)) as $seg) {
        if (substr($seg, 0, 4) === 'rsa=')       $rsa = substr($seg, 4);
        elseif (substr($seg, 0, 5) === 'sign=')  $md5 = substr($seg, 5);
    }
    if ($rsa === '') {
        throw new RuntimeException('响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）');
    }
    return ['data' => $data, 'ts' => $ts, 'rsa' => $rsa, 'md5' => $md5];
}

/** 验签。签名原文固定五段，只用值，顺序不可换。 */
function verify_signature(string $card, string $data, string $ts, string $rsaB64): void
{
    $raw = KEYT_USER_ID . '|' . KEYT_APP_NAME . '|' . $card . '|' . $data . '|' . $ts;
    $sig = base64_decode($rsaB64, true);

    if ($sig === false) {
        throw new RuntimeException('rsa 签名 base64 解码失败');
    }
    if (strlen($sig) !== 256) {
        throw new RuntimeException('签名长度 ' . strlen($sig) . ' 字节，RSA-2048 应为 256');
    }

    // openssl_verify 默认 PKCS#1 v1.5 填充（不是 PSS）
    $ok = openssl_verify($raw, $sig, KEYT_PUBLIC_KEY, OPENSSL_ALGO_SHA256);
    if ($ok !== 1) {
        throw new RuntimeException('RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配');
    }
}

/** 时间窗校验。 */
function check_window(string $ts): int
{
    $drift = abs(time() - (int) $ts);
    if ($drift > KEYT_WINDOW) {
        throw new RuntimeException('时间偏差 ' . $drift . ' 秒，请校准服务器时间');
    }
    return $drift;
}

/** 错误码 → 用户提示。 */
function error_text(string $code, string $mac): array
{
    $map = [
        'empty_card'           => ['请输入卡密', 'input'],
        'invalid_card'         => ['卡密格式不正确，请检查后重新输入', 'input'],
        'card_not_found'       => ['卡密不存在，请核对后重试', 'input'],
        'expired'              => ['卡密已到期，续费后可继续使用', 'renew'],
        'too_frequent'         => ['操作太频繁，请稍后再试', 'cooldown'],
        'device_mismatch'      => ['这台设备未授权，请联系客服解绑', 'support'],
        'online_limit_reached' => ['已在其他设备登录，请先退出或联系客服', 'support'],
        'banned'               => ['该卡密已被停用，请联系客服', 'support'],
        'trial_used'           => ['本机已使用过试用，购买后即可继续使用', 'renew'],
        'system_locked'        => ['服务暂时不可用，请稍后重试', 'retry'],
        'missing_params'       => ['请求参数不完整，请检查账号、应用名、机器码与卡密', 'support'],
        'app_not_found'        => ['应用不存在，请核对账号标识与应用名', 'support'],
    ];

    if (!isset($map[$code])) {
        return ['未知错误（' . $code . '），机器码：' . $mac, 'support'];
    }
    [$text, $action] = $map[$code];
    if ($action === 'support') {
        $text .= '（机器码：' . $mac . '）';
    }
    return [$text, $action];
}

/**
 * 主验证函数。
 *
 * @return array{ok:bool, code?:string, action?:string, message:string, body?:string}
 */
function keyt_verify(string $card, ?string $mac = null, bool $wantCore = false, string $lang = 'php'): array
{
    $mac = $mac ?? website_device_id();

    try {
        [$url, $nonce] = build_url($card, $mac, $wantCore, $lang);
        $body = fetch_body($url);
    } catch (RuntimeException $e) {
        return ['ok' => false, 'message' => $e->getMessage() . '，请稍后重试'];
    }

    try {
        $p = parse_response($body);
        verify_signature($card, $p['data'], $p['ts'], $p['rsa']);   // 先验签
        check_window($p['ts']);
    } catch (RuntimeException $e) {
        return ['ok' => false, 'message' => '响应校验失败：' . $e->getMessage()];
    }

    // 防重放第二层：响应 data 里必须回带本次请求的 _n
    if (!in_array('n=' . $nonce, explode('|', $p['data']), true)) {
        return ['ok' => false, 'message' => '响应与本次请求不匹配（疑似重放），请重试'];
    }

    $parts = explode('|', $p['data']);
    if ($parts[0] === 'ok') {
        $kind = $parts[1] ?? '';
        if ($kind === 'valid' && count($parts) >= 4) {
            $msg = '授权成功：剩余 ' . $parts[2] . ' 天 ' . $parts[3] . ' 分钟';
        } elseif ($kind === 'activate' && count($parts) >= 4) {
            $msg = '激活成功：共 ' . $parts[2] . ' 天，剩余 ' . $parts[3] . ' 分钟';
        } elseif ($kind === 'permanent') {
            $msg = '授权成功：终身卡';
        } else {
            $msg = '授权成功';
        }
        return ['ok' => true, 'message' => $msg, 'body' => $body];
    }

    if ($parts[0] === 'error') {
        $code = $parts[1] ?? 'unknown';
        [$text, $action] = error_text($code, $mac);
        return ['ok' => false, 'code' => $code, 'action' => $action, 'message' => $text];
    }

    return ['ok' => false, 'message' => '未知响应：' . substr($p['data'], 0, 80)];
}

// ---------------------------------------------------------------- 用法

if (PHP_SAPI === 'cli'
    && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    $r = keyt_verify('TEST-CARD-0001', 'A1B2C3D4E5F6MAC');
    echo $r['message'], PHP_EOL;
    exit($r['ok'] ? 0 : 1);
}

/*
// 表单提交场景：
$result = keyt_verify($_POST['card'] ?? '');
if ($result['ok']) {
    $_SESSION['licensed'] = true;
    header('Location: /dashboard.php');
} else {
    echo htmlspecialchars($result['message'], ENT_QUOTES, 'UTF-8');
    // action 为 renew 时展示购买入口，为 support 时展示客服入口
}
*/