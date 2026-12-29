// 卡密通（keyt.cn）Node.js 验证示例
// 运行：node examples/js/verify.mjs
// 要求：Node 18+（用到全局 fetch）与 node:crypto
//
// 说明：网络验证必须联网，客户端不缓存验证结果。

import crypto from "node:crypto";
import os from "node:os";

const USER_ID   = "your_account_id";
const APP_NAME  = "your_app_name";
const CARD      = "TEST-CARD-0001";
const API_BASE  = "https://www.keyt.cn/kami";
const TIMEOUT   = 8000;
const WINDOW    = 600;

const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
在此粘贴平台 RSA 公钥（2048 位）
-----END PUBLIC KEY-----`;

// ---------------------------------------------------------------- 机器码

/**
 * 12 位大写十六进制 + MAC 后缀，例如 A1B2C3D4E5F6MAC。
 * 取第一块有 MAC 的非内部网卡（有线优先，其次无线）。
 */
export function machineCode() {
  const ifaces = os.networkInterfaces();
  const candidates = [];

  for (const [name, list] of Object.entries(ifaces)) {
    for (const item of list ?? []) {
      if (item.internal) continue;
      if (!item.mac || item.mac === "00:00:00:00:00:00") continue;
      candidates.push({ name, mac: item.mac });
    }
  }

  // 有线网卡（eth / en / 以太网）优先，虚拟网卡（vEthernet / docker / vmnet）排后
  const virtual = /vEthernet|docker|vmnet|vbox|loopback|virtual/i;
  candidates.sort((a, b) => Number(virtual.test(a.name)) - Number(virtual.test(b.name)));

  if (!candidates.length) throw new Error("无法获取网卡物理地址");

  const hex = candidates[0].mac.replace(/:/g, "").toUpperCase();
  if (hex.length !== 12) throw new Error(`MAC 长度异常：${hex}`);
  return hex + "MAC";
}

// ---------------------------------------------------------------- 请求

function buildUrl(card, mac, { wantCore = false, lang = "js" } = {}) {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const ts =
    now.getFullYear().toString() +
    pad(now.getMonth() + 1) + pad(now.getDate()) +
    pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds());

  const params = new URLSearchParams({
    card,
    mac,
    app: APP_NAME,
    heart: "1",
    t: ts,
    _t: String(Math.floor(Date.now() / 1000)),
    _n: crypto.randomBytes(16).toString("hex"),
  });
  if (wantCore) {
    params.set("_core", "1");
    params.set("_lang", lang);
  }
  return `${API_BASE}/${USER_ID}/check.php?${params}`;
}

async function fetchBody(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT);
  try {
    const resp = await fetch(url, {
      headers: { "X-Kami-SigVer": "2" },
      signal: ctrl.signal,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.text();
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- 验签

function parseResponse(body) {
  // <data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
  const parts = body.trim().split("|");
  if (parts.length < 5) {
    throw new Error(`响应段数异常（${parts.length} 段）：${body.slice(0, 120)}`);
  }
  const [data, ts] = parts;
  let rsaB64 = null, md5Sign = null;
  for (const seg of parts.slice(2)) {
    if (seg.startsWith("rsa=")) rsaB64 = seg.slice(4);
    else if (seg.startsWith("sign=")) md5Sign = seg.slice(5);
  }
  if (!rsaB64) throw new Error("响应缺少 rsa 段（检查 X-Kami-SigVer 请求头）");
  return { data, ts, rsaB64, md5Sign };
}

function verifySignature(card, data, ts, rsaB64) {
  const raw = `${USER_ID}|${APP_NAME}|${card}|${data}|${ts}`;
  const sig = Buffer.from(rsaB64, "base64");

  if (sig.length !== 256) {
    throw new Error(`签名长度 ${sig.length} 字节，RSA-2048 应为 256`);
  }

  const v = crypto.createVerify("RSA-SHA256");
  v.update(raw, "utf8");
  v.end();

  // PKCS#1 v1.5 填充（不是 PSS）
  const ok = v.verify(
    { key: PUBLIC_KEY, padding: crypto.constants.RSA_PKCS1_PADDING },
    sig,
  );
  if (!ok) throw new Error("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配");
}

function checkWindow(ts) {
  const drift = Math.abs(Math.floor(Date.now() / 1000) - Number(ts));
  if (!Number.isFinite(drift)) throw new Error("响应时间戳非法");
  if (drift > WINDOW) throw new Error(`时间偏差 ${drift} 秒，请校准系统时间`);
  return drift;
}

// ---------------------------------------------------------------- 错误码

const ERRORS = {
  empty_card:           ["请输入卡密", "input"],
  invalid_card:         ["卡密格式不正确，请检查后重新输入", "input"],
  card_not_found:       ["卡密不存在，请核对后重试", "input"],
  expired:              ["卡密已到期，续费后可继续使用", "renew"],
  too_frequent:         ["操作太频繁，请稍后再试", "cooldown"],
  device_mismatch:      ["这台设备未授权，请联系客服解绑", "support"],
  online_limit_reached: ["已在其他设备登录，请先退出或联系客服", "support"],
  banned:               ["该卡密已被停用，请联系客服", "support"],
  trial_used:           ["本机已使用过试用，购买后即可继续使用", "renew"],
  trial_no_mac:         ["无法识别这台设备，请联系客服协助开通试用", "support"],
  system_locked:        ["服务暂时不可用，请稍后重试", "retry"],
};

// ---------------------------------------------------------------- 主流程

export async function verify(card, opts = {}) {
  const mac = opts.mac ?? machineCode();

  let body;
  try {
    body = await fetchBody(buildUrl(card, mac, opts));
  } catch (e) {
    return { ok: false, message: `网络连接失败：${e.message}` };
  }

  let parsed;
  try {
    parsed = parseResponse(body);
    verifySignature(card, parsed.data, parsed.ts, parsed.rsaB64);   // 先验签
    checkWindow(parsed.ts);
  } catch (e) {
    return { ok: false, message: `响应校验失败：${e.message}` };
  }

  if (parsed.data === "ok") return { ok: true, message: "授权成功", body };

  if (parsed.data.startsWith("error|")) {
    const code = parsed.data.slice(6);
    const entry = ERRORS[code];
    if (!entry) return { ok: false, code, message: `未知错误（${code}），机器码：${mac}` };
    const [text, action] = entry;
    return {
      ok: false,
      code,
      action,
      message: action === "support" ? `${text}\n机器码：${mac}` : text,
    };
  }

  return { ok: false, message: `未知响应：${parsed.data.slice(0, 80)}` };
}

// 直接运行时执行一次
if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/")}`) {
  const r = await verify(CARD);
  console.log(r.message);
  process.exit(r.ok ? 0 : 1);
}