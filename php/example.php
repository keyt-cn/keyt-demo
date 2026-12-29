<?php
/**
 * 卡密通（keyt.cn）网络验证最小示例 — PHP
 *
 * 适用于 PHP CLI / 桌面打包脚本；如果是网站页面，
 * 验证必须在服务端执行，不能只靠前端 JS 显示结果。
 *
 * 运行：php example.php
 */

// ===================== 改成你自己的 =====================
const USER_ID  = 'your_user_id';
const APP_NAME = 'your_app_name';
const CARD     = 'TEST-CARD-0000';
// ========================================================

const BASE_URL = 'https://www.keyt.cn';

const PUBLIC_KEY_PEM = <<<'PEM'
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

function machine_code(): string
{
    // 机器码规则：MAC 后 6 字节转 12 位大写十六进制 + 后缀 MAC，例 A1B2C3D4E5F6MAC
    // 换网卡会变；多网卡、虚拟机的处理见 docs/machine-code.md
    foreach (scandir('/sys/class/net') ?: [] as $nic) {
        if ($nic === '.' || $nic === '..' || $nic === 'lo') continue;
        $mac = @file_get_contents("/sys/class/net/{$nic}/address");
        if ($mac && strlen(trim($mac)) === 17) {
            return strtoupper(str_replace(':', '', trim($mac))) . 'MAC';
        }
    }
    if (PHP_OS_FAMILY === 'Windows') {
        $out = shell_exec('getmac');
        if (preg_match('/([0-9A-F]{2}(?:-[0-9A-F]{2}){5})/i', (string)$out, $m)) {
            return strtoupper(str_replace('-', '', $m[1])) . 'MAC';
        }
    }
    throw new RuntimeException('无法获取机器码');
}

function check(string $mac, bool $withCore = false): string
{
    $nonce = bin2hex(random_bytes(16));
    $params = [
        'card'  => CARD,
        'mac'   => $mac,
        'app'   => APP_NAME,
        'heart' => '1',
        't'     => date('YmdHis'),
        '_t'    => (string)time(),
        '_n'    => $nonce,
    ];
    if ($withCore) {
        $params['_core'] = '1';
        $params['_lang'] = 'php';
    }

    $url = BASE_URL . '/kami/' . USER_ID . '/check.php?' . http_build_query($params);

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER     => ['X-Kami-SigVer: 2'],
    ]);
    $raw = curl_exec($ch);
    if ($raw === false) {
        throw new RuntimeException('请求失败：' . curl_error($ch));
    }
    curl_close($ch);

    return parse_and_verify(trim($raw), $nonce);
}

function parse_and_verify(string $raw, string $expectedNonce): string
{
    $idx = strpos($raw, '|sign=');
    if ($idx === false) throw new RuntimeException('响应缺少 sign 字段');

    $body = substr($raw, 0, $idx);
    $sep  = strrpos($body, '|');
    $data = substr($body, 0, $sep);
    $ts   = trim(substr($body, $sep + 1));

    if (!ctype_digit($ts)) throw new RuntimeException('时间戳格式错误');
    if (abs(time() - (int)$ts) > 600) {
        throw new RuntimeException('本机时间与服务器相差过大，请校准系统时间');
    }

    $rsaPos = strpos($raw, '|rsa=');
    if ($rsaPos === false) throw new RuntimeException('响应缺少 rsa 字段，检查请求头');
    $sig = base64_decode(trim(substr($raw, $rsaPos + 5)), true);
    if ($sig === false || strlen($sig) !== 256) throw new RuntimeException('签名长度异常');

    $origin = USER_ID . '|' . APP_NAME . '|' . CARD . '|' . $data . '|' . $ts;

    // 第三个参数必须是公钥，不是证书；比较用严格等于 1
    $result = openssl_verify($origin, $sig, PUBLIC_KEY_PEM, OPENSSL_ALGO_SHA256);
    if ($result !== 1) throw new RuntimeException('RSA 验签失败，响应可能被篡改');

    if (strpos('|' . $data, '|n=' . $expectedNonce) === false) {
        throw new RuntimeException('nonce 不一致，疑似重放');
    }

    return $data;
}

$mac  = machine_code();
echo "机器码：{$mac}\n";

$data = check($mac, true);
if (str_starts_with($data, 'error|')) {
    echo "验证失败：{$data}\n";
    exit(1);
}
echo "授权成功：{$data}\n";
