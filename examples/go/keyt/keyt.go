// Package keyt 提供卡密通（keyt.cn）验证的公共能力：
// 机器码、请求构造、响应解析、RSA 验签、时间窗与错误码文案。
//
// 仅依赖 Go 标准库（Go 1.20+）。
package keyt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 配置（改成你自己的）

const (
	UserID   = "your_account_id"
	AppName  = "your_app_name"
	APIBase  = "https://www.keyt.cn/kami"
	Window   = 600 // 时间窗 ±600 秒
	TestCard = "TEST-CARD-0001"
)

// PublicKeyPEM 平台 RSA 公钥（PEM）。从后台或对接包复制，首尾行与换行要完整。
const PublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmZUXcoCraZ8aSVHf644J
hpE/qoO92L7jtk/2Hr+bVziGVEIgqtknYeDyWqziX7+OpXKaZ8Oi22UkE7vutRzB
7eG9P/cCEcuSbjv7kdV1gXYBc8AWBcvMwW1VWQfUcRAZ39WHOsxQ1sINFYtHoSmk
2rp8A/1kmjaBCNrmGQfY1I2qqJ+2Z3FtFKsK85lHt59p2dlbWpjPkcxGy1zUSdJ1
asdrWL9kkevdvazMJMMflpvZfUFt4VPS+R4wxGePcX+7rY/41rESkK3iqeJOkN9a
b/zQzbcFFu0aqCw49u+Qj5MVd0odl12Bry9B57msbE2wQx6HvQMd5Z47EbQBqTFM
TwIDAQAB
-----END PUBLIC KEY-----`

var httpClient = &http.Client{Timeout: 8 * time.Second}

// ---------------------------------------------------------------- 机器码

// MachineCode 返回 12 位大写十六进制 + MAC 后缀，例如 A1B2C3D4E5F6MAC。
// 漏掉 MAC 后缀是最常见的 device_mismatch 原因。
func MachineCode() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if len(ifi.HardwareAddr) != 6 {
			continue
		}

		var sb strings.Builder
		for _, b := range ifi.HardwareAddr {
			fmt.Fprintf(&sb, "%02X", b)
		}
		return sb.String() + "MAC", nil
	}
	return "", fmt.Errorf("无法获取网卡物理地址")
}

// ---------------------------------------------------------------- 请求

// NewNonce 生成 32 位小写 hex 随机串（每次请求都要换）。
func NewNonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// BuildURL 组装验证/心跳请求地址，同时返回本次 nonce 用于响应回带校验。
func BuildURL(card, mac string, wantCore bool, lang string) (string, string) {
	now := time.Now()
	q := url.Values{}
	q.Set("card", card)
	q.Set("mac", mac)
	q.Set("app", AppName)
	q.Set("heart", "1")
	q.Set("t", now.Format("20060102150405")) // 14 位
	q.Set("_t", strconv.FormatInt(now.Unix(), 10))
	nonce := NewNonce()
	q.Set("_n", nonce)
	if wantCore {
		q.Set("_core", "1")
		q.Set("_lang", lang)
	}
	return fmt.Sprintf("%s/%s/check.php?%s", APIBase, UserID, q.Encode()), nonce
}

// Fetch 发送 GET 请求。X-Kami-SigVer: 2 不能省，否则响应不带 rsa 段。
func Fetch(rawURL string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Kami-SigVer", "2")
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "KeytDemo/1.0 (Go)")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ---------------------------------------------------------------- 解析与验签

// Parsed 是解析后的响应：data 本身可能含竖线，ts 单独拆出，rsa 为签名 Base64。
type Parsed struct {
	Data   string
	Ts     string
	RsaB64 string
}

// ParseResponse 解析 <data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>。
//
// data 本身也可能含竖线（如 ok|valid|30|43200|n=xxx、error|card_not_found|n=xxx），
// 所以先按 "|sign=" 切掉尾部，再从左侧最后一个 "|" 拆出 ts，前面全部是 data。
func ParseResponse(body string) (*Parsed, error) {
	body = strings.TrimSpace(body)
	signIdx := strings.Index(body, "|sign=")
	if signIdx < 0 {
		return nil, fmt.Errorf("响应缺少 sign 段：%s", Truncate(body, 120))
	}

	head := body[:signIdx]
	sep := strings.LastIndex(head, "|")
	if sep < 0 {
		return nil, fmt.Errorf("响应缺少时间戳段：%s", Truncate(body, 120))
	}
	p := &Parsed{Data: head[:sep], Ts: head[sep+1:]}
	if _, err := strconv.ParseInt(p.Ts, 10, 64); err != nil {
		return nil, fmt.Errorf("响应时间戳非法：%q", p.Ts)
	}

	for _, seg := range strings.Split(body[signIdx+1:], "|") {
		if strings.HasPrefix(seg, "rsa=") {
			p.RsaB64 = seg[4:]
		}
	}
	if p.RsaB64 == "" {
		return nil, fmt.Errorf("响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）")
	}
	return p, nil
}

// VerifyRaw 用平台公钥校验一段签名原文（PKCS#1 v1.5 + SHA-256）。
func VerifyRaw(raw, rsaB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(rsaB64)
	if err != nil {
		return fmt.Errorf("rsa 签名 base64 解码失败：%w", err)
	}
	if len(sig) != 256 {
		return fmt.Errorf("签名长度 %d 字节，RSA-2048 应为 256", len(sig))
	}

	block, _ := pem.Decode([]byte(PublicKeyPEM))
	if block == nil {
		return fmt.Errorf("公钥 PEM 解析失败（首尾行是否完整？）")
	}
	keyAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("公钥解析失败：%w", err)
	}
	pub, ok := keyAny.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("公钥不是 RSA 类型")
	}

	digest := sha256.Sum256([]byte(raw))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配")
	}
	return nil
}

// VerifySignature 校验 check.php 响应：签名原文固定五段，只用值，顺序不可换。
func VerifySignature(card string, p *Parsed) error {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s", UserID, AppName, card, p.Data, p.Ts)
	return VerifyRaw(raw, p.RsaB64)
}

// CheckWindow 校验响应时间戳与本机时间相差不超过 600 秒。
func CheckWindow(p *Parsed) error {
	ts, err := strconv.ParseInt(p.Ts, 10, 64)
	if err != nil {
		return fmt.Errorf("响应时间戳非法")
	}
	drift := time.Now().Unix() - ts
	if drift < 0 {
		drift = -drift
	}
	if drift > Window {
		return fmt.Errorf("时间偏差 %d 秒，请校准系统时间", drift)
	}
	return nil
}

// HasNonce 检查响应 data 分段里是否回带了本次请求的 nonce。
func HasNonce(data, nonce string) bool {
	for _, seg := range strings.Split(data, "|") {
		if seg == "n="+nonce {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- 错误码

var errorMap = map[string][2]string{
	"empty_card":           {"请输入卡密", "input"},
	"invalid_card":         {"卡密格式不正确，请检查后重新输入", "input"},
	"card_not_found":       {"卡密不存在，请核对后重试", "input"},
	"expired":              {"卡密已到期，续费后可继续使用", "renew"},
	"too_frequent":         {"操作太频繁，请稍后再试", "cooldown"},
	"device_mismatch":      {"这台设备未授权，请联系客服解绑", "support"},
	"online_limit_reached": {"已在其他设备登录，请先退出或联系客服", "support"},
	"banned":               {"该卡密已被停用，请联系客服", "support"},
	"trial_used":           {"本机已使用过试用，购买后即可继续使用", "renew"},
	"system_locked":        {"服务暂时不可用，请稍后重试", "retry"},
	"missing_params":       {"请求参数不完整，请检查账号、应用名、机器码与卡密", "support"},
	"app_not_found":        {"应用不存在，请核对账号标识与应用名", "support"},
	"unbind_disabled":      {"该卡密未开启自助解绑，请联系管理员在后台开启", "support"},
	"not_bound":            {"当前卡密没有绑定设备，无需解绑，请直接验证", "input"},
	"not_activated":        {"卡密尚未激活，请先验证/激活后再解绑", "input"},
	"config_error":         {"应用配置缺失，请联系管理员", "support"},
}

// ErrorText 把错误码翻译成给用户看的提示与处理方向（input/renew/cooldown/support/retry）。
func ErrorText(code, mac string) (string, string) {
	if e, ok := errorMap[code]; ok {
		text, action := e[0], e[1]
		if action == "support" {
			text += "\n机器码：" + mac
		}
		return text, action
	}
	return fmt.Sprintf("未知错误（%s），机器码：%s", code, mac), "support"
}

// Truncate 按字符截断，避免把中文截成半个。
func Truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ---------------------------------------------------------------- 主流程

// Verify 返回 (是否通过, 给用户看的提示)。
func Verify(card string) (bool, string) {
	mac, err := MachineCode()
	if err != nil {
		return false, "无法识别这台设备，请联系客服协助开通"
	}

	rawURL, nonce := BuildURL(card, mac, false, "go")
	body, err := Fetch(rawURL)
	if err != nil {
		return false, fmt.Sprintf("网络连接失败：%v，请检查网络后重试", err)
	}

	p, err := ParseResponse(body)
	if err != nil {
		return false, "响应解析失败：" + err.Error()
	}

	// 先验签，再解析业务态。顺序不能反。
	if err := VerifySignature(card, p); err != nil {
		return false, "响应校验失败：" + err.Error()
	}
	if err := CheckWindow(p); err != nil {
		return false, err.Error()
	}
	if !HasNonce(p.Data, nonce) {
		return false, "响应与本次请求不匹配（疑似重放），请重试"
	}

	parts := strings.Split(p.Data, "|")
	if parts[0] == "ok" {
		kind := ""
		if len(parts) > 1 {
			kind = parts[1]
		}
		if kind == "valid" && len(parts) >= 4 {
			return true, fmt.Sprintf("授权成功：剩余 %s 天 %s 分钟", parts[2], parts[3])
		}
		if kind == "activate" && len(parts) >= 4 {
			return true, fmt.Sprintf("激活成功：共 %s 天，剩余 %s 分钟", parts[2], parts[3])
		}
		if kind == "permanent" {
			return true, "授权成功：终身卡"
		}
		return true, "授权成功"
	}

	if parts[0] == "error" {
		code := "unknown"
		if len(parts) > 1 {
			code = parts[1]
		}
		text, _ := ErrorText(code, mac)
		return false, text
	}

	return false, "未知响应：" + Truncate(p.Data, 80)
}

// ---------------------------------------------------------------- 自助解绑

// SelfUnbind 调用 act=self_unbind 解除当前卡密的设备绑定。
// 返回 (是否成功, 给用户看的提示)；成功文案来自服务端（含扣费/免费次数/剩余时间）。
func SelfUnbind(card string) (bool, string) {
	mac, err := MachineCode()
	if err != nil {
		return false, "无法识别这台设备，请联系客服协助开通"
	}

	q := url.Values{}
	q.Set("act", "self_unbind")
	q.Set("card", card)
	q.Set("mac", mac)
	q.Set("app", AppName)
	q.Set("_t", strconv.FormatInt(time.Now().Unix(), 10))
	nonce := NewNonce()
	q.Set("_n", nonce)
	rawURL := fmt.Sprintf("%s/%s/check.php?%s", APIBase, UserID, q.Encode())

	body, err := Fetch(rawURL)
	if err != nil {
		return false, fmt.Sprintf("网络连接失败：%v，请稍后重试", err)
	}

	p, err := ParseResponse(body)
	if err != nil {
		return false, "响应解析失败：" + err.Error()
	}
	if err := VerifySignature(card, p); err != nil {
		return false, "响应校验失败：" + err.Error()
	}
	if err := CheckWindow(p); err != nil {
		return false, err.Error()
	}
	if !HasNonce(p.Data, nonce) {
		return false, "响应与本次请求不匹配（疑似重放），请重试"
	}

	parts := strings.Split(p.Data, "|")
	if parts[0] == "ok" {
		if len(parts) > 1 && parts[1] != "" {
			return true, parts[1]
		}
		return true, "解绑成功"
	}
	if parts[0] == "error" {
		code := "unknown"
		if len(parts) > 1 {
			code = parts[1]
		}
		if _, ok := errorMap[code]; ok {
			text, _ := ErrorText(code, mac)
			return false, text
		}
		// 服务端直接返回的中文提示（每日次数上限/剩余时长不足等）原样展示
		return false, code
	}
	return false, "未知响应：" + Truncate(p.Data, 80)
}
