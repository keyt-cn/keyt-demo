<?php
/**
 * 卡密通（keyt.cn）PHP 自助解绑示例
 * ==================================
 *
 * 运行：php examples/php/self_unbind.php（需与 verify.php 同目录）
 *
 * 说明：用户换设备时调用 act=self_unbind 解除卡密绑定，随后可在新设备重新验证。
 *   GET check.php?act=self_unbind&card=&mac=&app=&_t=&_n=
 *   请求头 X-Kami-SigVer: 2；响应与验证接口同一套签名，必须验签 + 时间窗 + n= 回带校验。
 *   成功响应是 ok|解绑成功，...（不是 ok|valid/ok|activate），判断第一段为 ok 即成功。
 *   是否开启/扣费/每日次数由开发者后台配置；客户端只展示服务端返回文案。
 */

declare(strict_types=1);

require_once __DIR__ . '/verify.php';

const KEYT_UNBIND_CARD = 'TEST-CARD-0001';
const KEYT_UNBIND_MAC  = 'A1B2C3D4E5F6MAC';

/** 自助解绑错误码 → 用户提示（未列出的中文提示原样返回）。 */
function keyt_unbind_error_text(string $code, string $mac): string
{
    $map = [
        'unbind_disabled' => '该卡密未开启自助解绑，请联系管理员在后台开启（机器码：{mac}）',
        'not_bound'       => '当前卡密没有绑定设备，无需解绑，请直接验证',
        'not_activated'   => '卡密尚未激活，请先验证/激活后再解绑',
        'card_not_found'  => '卡密不存在，请核对后重试',
        'missing_params'  => '请求参数不完整，请检查卡密、机器码与应用名',
        'app_not_found'   => '应用不存在，请核对账号标识与应用名',
        'config_error'    => '应用配置缺失，请联系管理员',
        'expired'         => '卡密已过期，无法解绑',
    ];
    if (isset($map[$code])) {
        return str_replace('{mac}', $mac, $map[$code]);
    }
    // 服务端直接返回的中文提示（如“今日自助解绑次数已达上限（1次），请明日再试”）原样展示
    return $code;
}

/**
 * 调用自助解绑。
 *
 * @return array{ok:bool, message:string}
 */
function keyt_self_unbind(string $card, string $mac): array
{
    $nonce = bin2hex(random_bytes(16));
    $params = [
        'act'  => 'self_unbind',
        'card' => $card,
        'mac'  => $mac,
        'app'  => KEYT_APP_NAME,
        '_t'   => (string)time(),
        '_n'   => $nonce,
    ];
    $url = KEYT_API_BASE . '/' . KEYT_USER_ID . '/check.php?' . http_build_query($params);

    try {
        $body = fetch_body($url);   // 已带 X-Kami-SigVer: 2 与超时/证书校验
        $p = parse_response($body);
        verify_signature($card, $p['data'], $p['ts'], $p['rsa']);   // 先验签
        check_window($p['ts']);
    } catch (Throwable $e) {
        return ['ok' => false, 'message' => $e->getMessage()];
    }

    // 防重放第二层：响应 data 分段里必须回带本次请求的 _n
    if (!in_array('n=' . $nonce, explode('|', $p['data']), true)) {
        return ['ok' => false, 'message' => '响应与本次请求不匹配（疑似重放），请重试'];
    }

    $parts = explode('|', $p['data']);
    if ($parts[0] === 'ok') {
        $msg = (isset($parts[1]) && $parts[1] !== '') ? $parts[1] : '解绑成功';
        return ['ok' => true, 'message' => $msg];
    }
    if ($parts[0] === 'error') {
        $code = $parts[1] ?? 'unknown';
        return ['ok' => false, 'message' => keyt_unbind_error_text($code, $mac)];
    }
    return ['ok' => false, 'message' => '未知响应：' . substr($p['data'], 0, 80)];
}

if (PHP_SAPI === 'cli'
    && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    $r = keyt_self_unbind(KEYT_UNBIND_CARD, KEYT_UNBIND_MAC);
    if ($r['ok']) {
        echo '解绑成功：' . $r['message'] . PHP_EOL;
        exit(0);
    }
    fwrite(STDERR, '解绑失败：' . $r['message'] . PHP_EOL);
    exit(1);
}
