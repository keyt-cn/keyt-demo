// 卡密通（keyt.cn）Node.js 自助解绑示例
// 运行：node examples/js/self_unbind.mjs（需与 verify.mjs 同目录）
//
// 说明：用户换设备时自己解除卡密绑定，随后可在新设备重新验证。
//   GET check.php?act=self_unbind&card=&mac=&app=&_t=&_n=
//   请求头 X-Kami-SigVer: 2；响应与验证接口同一套签名，必须验签 + 校验时间窗 + 核对 n=。
//   成功响应是 ok|解绑成功，...（不是 ok|valid / ok|activate），判断第一段为 ok 即成功。
//   是否开启/扣费/每日次数由开发者后台配置；客户端只展示服务端返回文案。

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  API_BASE, APP_NAME, USER_ID,
  parseResponse, verifySignature, checkWindow,
} from "./verify.mjs";

const CARD = "TEST-CARD-0001";
const TIMEOUT = 8000;
const WINDOW = 600;

const UNBIND_ERRORS = {
  unbind_disabled: "该卡密未开启自助解绑，请联系管理员在后台开启（机器码：{mac}）",
  not_bound: "当前卡密没有绑定设备，无需解绑，请直接验证",
  not_activated: "卡密尚未激活，请先验证/激活后再解绑",
  card_not_found: "卡密不存在，请核对后重试",
  missing_params: "请求参数不完整，请检查卡密、机器码与应用名",
  app_not_found: "应用不存在，请核对账号标识与应用名",
  config_error: "应用配置缺失，请联系管理员",
  expired: "卡密已过期，无法解绑",
};

export async function selfUnbind(card, mac) {
  if (!mac) throw new Error("缺少机器码");
  const nonce = crypto.randomBytes(16).toString("hex"); // 每次请求都要换

  const params = new URLSearchParams({
    act: "self_unbind",
    card,
    mac,
    app: APP_NAME,
    _t: String(Math.floor(Date.now() / 1000)),
    _n: nonce,
  });
  const url = `${API_BASE}/${USER_ID}/check.php?${params}`;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT);
  let body;
  try {
    const resp = await fetch(url, {
      headers: { "X-Kami-SigVer": "2" },
      signal: ctrl.signal,
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    body = await resp.text();
  } catch (e) {
    return { ok: false, message: `网络连接失败：${e.message}，请稍后重试` };
  } finally {
    clearTimeout(timer);
  }

  let parsed;
  try {
    parsed = parseResponse(body);
    verifySignature(card, parsed.data, parsed.ts, parsed.rsaB64); // 先验签
    checkWindow(parsed.ts);
  } catch (e) {
    return { ok: false, message: `响应校验失败：${e.message}` };
  }

  // 防重放第二层：响应 data 分段里必须回带本次请求的 _n
  if (!parsed.data.split("|").includes("n=" + nonce)) {
    return { ok: false, message: "响应与本次请求不匹配（疑似重放），请重试" };
  }

  const parts = parsed.data.split("|");
  if (parts[0] === "ok") {
    return { ok: true, message: parts[1] || "解绑成功" };
  }
  if (parts[0] === "error") {
    const code = parts[1] ?? "unknown";
    const mapped = UNBIND_ERRORS[code];
    if (mapped) return { ok: false, code, message: mapped.replace("{mac}", mac) };
    // 服务端直接返回的中文提示（如每日次数上限/剩余时长不足）原样展示
    return { ok: false, code, message: code };
  }
  return { ok: false, message: `未知响应：${parsed.data.slice(0, 80)}` };
}

async function demo() {
  // 演示用机器码（与 verify.mjs 一样可从网卡获取，或由宿主传入）
  const { machineCode } = await import("./verify.mjs");
  const mac = machineCode();
  const r = await selfUnbind(CARD, mac);
  console.log((r.ok ? "解绑成功：" : "解绑失败：") + r.message);
  process.exit(r.ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await demo();
}
