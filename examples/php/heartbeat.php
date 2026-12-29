<?php
/**
 * 卡密通（keyt.cn）PHP 心跳示例
 * ==============================
 *
 * 心跳是续租，不是打招呼：
 *   - 间隔 55 秒（不低于 50 秒）
 *   - 失败按 5 / 15 / 30 秒退避
 *   - 连续失败 5 次退出（可配置 3–5 次）
 *
 * 适用：PHP CLI 工具、桌面打包脚本、常驻命令行进程。
 * Web 页面不要用 sleep 循环（会占住 PHP-FPM 进程），网页场景由前端
 * 定时调用一次 keyt_heartbeat_beat() 或由本服务端做短周期检查。
 *
 * 运行：php examples/php/heartbeat.php
 * 依赖同目录的 verify.php（curl + openssl）。
 */

declare(strict_types=1);

require_once __DIR__ . '/verify.php';

const KEYT_HB_INTERVAL = 55;             // 秒，不要低于 50
const KEYT_HB_BACKOFF  = [5, 15, 30];    // 失败后的等待序列
const KEYT_HB_MAX_FAILS = 5;             // 连续失败上限

// 演示用卡密与机器码（换成你自己的值；机器码必须与首次激活一致）
const KEYT_HB_CARD = 'TEST-CARD-0001';
const KEYT_HB_MAC  = 'A1B2C3D4E5F6MAC';

/**
 * 发一次心跳并完成验签、时间窗与 nonce 回带校验。
 *
 * @return array{ok:bool, data?:string, code?:string, message:string}
 *   ok=true           心跳成功
 *   ok=false + code   服务端明确返回的业务错误（如 expired / too_frequent）
 *   ok=false 无 code  网络或响应校验失败（按普通失败退避重试）
 */
function keyt_heartbeat_beat(string $card, string $mac): array
{
    try {
        [$url, $nonce] = build_url($card, $mac, false, 'php');   // 心跳不带 _core / _lang
        $body = fetch_body($url);

        $p = parse_response($body);
        verify_signature($card, $p['data'], $p['ts'], $p['rsa']);   // 先验签
        check_window($p['ts']);

        // 防重放：响应 data 里必须回带本次请求的 _n
        if (!in_array('n=' . $nonce, explode('|', $p['data']), true)) {
            return ['ok' => false, 'message' => '响应与本次请求不匹配（疑似重放）'];
        }

        $parts = explode('|', $p['data']);
        if ($parts[0] === 'ok') {
            return ['ok' => true, 'data' => $p['data'], 'message' => 'ok'];
        }
        if ($parts[0] === 'error') {
            $code = $parts[1] ?? 'unknown';
            return ['ok' => false, 'code' => $code, 'message' => '服务端返回错误：' . $code];
        }
        return ['ok' => false, 'message' => '未知响应：' . substr($p['data'], 0, 80)];
    } catch (Throwable $e) {
        return ['ok' => false, 'message' => $e->getMessage()];
    }
}

/**
 * 心跳主循环（CLI）。
 *
 * @param callable(string):void|null $on_warn 轻提示回调
 * @param callable(string):void|null $on_lost 授权失效回调（默认打印并 exit(1)）
 */
function keyt_heartbeat_run(string $card, string $mac, ?callable $on_warn = null, ?callable $on_lost = null): void
{
    $on_warn = $on_warn ?? static function (string $msg): void {
        fwrite(STDERR, '【提示】' . $msg . PHP_EOL);
    };
    $on_lost = $on_lost ?? static function (string $msg): void {
        fwrite(STDERR, '【授权失效】' . $msg . PHP_EOL);
        exit(1);
    };

    $fails = 0;

    while (true) {
        $r = keyt_heartbeat_beat($card, $mac);

        if ($r['ok']) {
            $fails = 0;
            $wait  = KEYT_HB_INTERVAL;
        } elseif (isset($r['code'])) {
            $code = $r['code'];
            if ($code === 'too_frequent') {
                // 频率保护属于临时失败：等下一个正常周期再试，不累计失败次数
                $on_warn('心跳过于频繁，将在下一周期重试');
                $wait = KEYT_HB_INTERVAL;
            } else {
                // 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
                $on_lost('授权已失效（' . $code . '），请检查卡密状态');
                return;
            }
        } else {
            $fails++;
            $wait = KEYT_HB_BACKOFF[min($fails - 1, count(KEYT_HB_BACKOFF) - 1)];

            if ($fails === 1) {
                $on_warn('网络连接不稳定，正在重试…');
            } elseif ($fails >= 3) {
                $on_warn('网络连接失败，请检查网络后重试');
            }

            if ($fails >= KEYT_HB_MAX_FAILS) {
                $on_lost('无法连接验证服务器（连续 ' . $fails . ' 次失败）');
                return;
            }
        }

        sleep($wait);
    }
}

if (PHP_SAPI === 'cli'
    && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    keyt_heartbeat_run(KEYT_HB_CARD, KEYT_HB_MAC);
}
