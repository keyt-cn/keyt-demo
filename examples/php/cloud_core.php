<?php
/**
 * 卡密通（keyt.cn）PHP 云端核心下发示例
 * ====================================
 *
 * 核心代码不打进安装包：验证成功时，服务端把核心内容附在同一条验证响应里下发，
 * 客户端只在内存里执行、不落盘。
 *
 * 响应中的业务数据 data 形如：
 *   ok|valid|30|43200|n=<nonce>|core=<base64>|core_lang=php|core_sha=<sha256>
 *   ok|activate|30|43200|n=<nonce>|core=...
 *   ok|permanent|n=<nonce>|core=...
 *
 *   core=（必填）：核心内容 Base64（PHP 为 UTF-8 源码）
 *   core_lang=：语言标识，必须与请求的 _lang 一致
 *   core_sha=：core 解码后原始字节的 SHA-256（hex），用于完整性核对
 *
 * 限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
 * 核心约定入口：krt_core_entry($arg)（按你上传的核心实际入口调整）。
 *
 * 运行：php examples/php/cloud_core.php
 * 依赖同目录的 verify.php（curl + openssl）。
 */

declare(strict_types=1);

require_once __DIR__ . '/verify.php';

// 演示用卡密与机器码（换成你自己的值；机器码必须与首次激活一致）
const KEYT_CORE_CARD = 'TEST-CARD-0001';
const KEYT_CORE_MAC  = 'A1B2C3D4E5F6MAC';
const KEYT_CORE_LANG = 'php';

/**
 * 从验签通过后的 data 里拆出核心内容。
 *
 * @return array{src:string, lang:string, sha256:string}
 * @throws RuntimeException 核心格式/语言/完整性校验失败
 */
function keyt_extract_core(string $data, string $expectedLang = KEYT_CORE_LANG): array
{
    $coreB64 = '';
    $coreLang = '';
    $coreSha = '';

    foreach (explode('|', $data) as $seg) {
        if (strncmp($seg, 'core=', 5) === 0) {
            $coreB64 = substr($seg, 5);
        } elseif (strncmp($seg, 'core_lang=', 10) === 0) {
            $coreLang = substr($seg, 10);
        } elseif (strncmp($seg, 'core_sha=', 9) === 0) {
            $coreSha = substr($seg, 9);
        }
    }

    if ($coreB64 === '') {
        return ['src' => '', 'lang' => '', 'sha256' => ''];
    }

    $raw = base64_decode($coreB64, true);
    if ($raw === false) {
        throw new RuntimeException('core 内容不是合法 Base64');
    }

    if ($coreLang !== '' && $coreLang !== $expectedLang) {
        throw new RuntimeException('核心语言不匹配：请求 ' . $expectedLang . '，服务端返回 ' . $coreLang);
    }

    $actualSha = hash('sha256', $raw);
    if ($coreSha !== '' && !hash_equals(strtolower($coreSha), $actualSha)) {
        throw new RuntimeException('核心完整性校验失败（core_sha 不一致）');
    }

    return ['src' => $raw, 'lang' => $coreLang !== '' ? $coreLang : $expectedLang, 'sha256' => $actualSha];
}

/**
 * 在内存里执行 PHP 核心（不落盘）。
 *
 * 安全前提：只有经过 RSA 验签 + core_sha 校验的代码才会到这里。
 * 生产环境若担心 eval 的调试限制，可改为「随机临时文件（0600、不在 Web 根目录）
 * 写入后 include，执行完 unlink」——见 docs/给AI的任务书.txt 3.2.7。
 */
function keyt_run_core(string $code, $arg = null)
{
    // 去掉开头的 PHP 开始标签与结尾的关闭标签，避免 eval 的作用域与输出差异
    $code = preg_replace('/^\s*<\?php\b/i', '', $code, 1) ?? $code;
    $code = preg_replace('/\?>\s*$/', '', $code, 1) ?? $code;

    eval($code);

    if (!function_exists('krt_core_entry')) {
        throw new RuntimeException('核心缺少约定入口函数 krt_core_entry($arg)');
    }
    return krt_core_entry($arg);
}

function keyt_cloud_core_main(): int
{
    $mac = KEYT_CORE_MAC;
    // 演示：首次验证直接带 _core=1，核心随同一条响应一起下发（只发一次请求）
    $r = keyt_verify(KEYT_CORE_CARD, $mac, true, KEYT_CORE_LANG);
    if (!$r['ok']) {
        fwrite(STDERR, '验证未通过：' . $r['message'] . PHP_EOL);
        return 1;
    }

    // keyt_verify 已验签 + 校验时间窗 + 核对 nonce，这里重新解析已验证的 body 取 data
    $p = parse_response((string)$r['body']);

    try {
        $core = keyt_extract_core($p['data'], KEYT_CORE_LANG);
    } catch (RuntimeException $e) {
        fwrite(STDERR, '核心提取失败：' . $e->getMessage() . PHP_EOL);
        return 1;
    }

    if ($core['src'] === '') {
        // 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
        fwrite(STDERR, "未取到核心内容：请确认后台已为当前应用上传 php 核心（或稍等几秒重试）" . PHP_EOL);
        return 1;
    }

    try {
        $result = keyt_run_core($core['src'], ['card' => KEYT_CORE_CARD, 'mac' => $mac]);
        echo '核心执行结果：' . (is_string($result) ? $result : json_encode($result, JSON_UNESCAPED_UNICODE)) . PHP_EOL;
        return 0;
    } catch (Throwable $e) {
        fwrite(STDERR, '核心执行失败：' . $e->getMessage() . PHP_EOL);
        return 1;
    }
}

if (PHP_SAPI === 'cli'
    && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === realpath(__FILE__)) {
    exit(keyt_cloud_core_main());
}
