// 卡密通（keyt.cn）Go 验证示例
//
// 运行：
//     go mod init keyt-demo
//     go run examples/go/verify.go
//
// 说明：网络验证必须联网；客户端只存卡密，不缓存验证结果。
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ---------------------------------------------------------------- 配置

const (
	userId   = "your_account_id"
	appName  = "your_app_name"
	testCard = "TEST-CARD-0001"
	apiBase  = "https://www.keyt.cn/kami"
	window   = 600 // 时间窗 ±600 秒
)

// 平台 RSA 公钥（PEM）。从后台或对接包复制，首尾行与换行要完整。
const publicKeyPEM = `-----BEGIN PUBLIC KEY-----
在此粘贴平台 RSA 公钥（2048 位）
-----END PUBLIC KEY-----`

var client = &http.Client{Timeout: 8 * time.Second}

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

func randomNonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", buf)
}

func buildURL(card, mac string, wantCore bool, lang string) string {
	now := time.Now()
	q := url.Values{}
	q.Set("card", card)
	q.Set("mac", mac)
	q.Set("app", appName)
	q.Set("heart", "1")
	q.Set("t", now.Format("20060102150405")) // 14 位
	q.Set("_t", fmt.Sprintf("%d", now.Unix()))
	q.Set("_n", randomNonce())
	if wantCore {
		q.Set("_core", "1")
		q.Set("_lang", lang)
	}
	return fmt.Sprintf("%s/%s/check.php?%s", apiBase, userId, q.Encode())
}

func fetchBody(rawURL string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Kami-SigVer", "2") // 少了它响应不带 rsa 段

	resp, err := client.Do(req)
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

type parsed struct {
	data   string
	ts     string
	rsaB64 string
}

// parseResponse 解析 <data>|<ts>|sign=<md5>|alg=RS256|rsa=<base64>
func parseResponse(body string) (*parsed, error) {
	parts := strings.Split(strings.TrimSpace(body), "|")
	if len(parts) < 5 {
		return nil, fmt.Errorf("响应段数异常（%d 段）：%s", len(parts), truncate(body, 120))
	}

	p := &parsed{data: parts[0], ts: parts[1]}
	for _, seg := range parts[2:] {
		if strings.HasPrefix(seg, "rsa=") {
			p.rsaB64 = seg[4:]
		}
	}
	if p.rsaB64 == "" {
		return nil, fmt.Errorf("响应缺少 rsa 签名段（检查 X-Kami-SigVer 请求头）")
	}
	return p, nil
}

// verifySignature 签名原文固定五段，只用值，顺序不可换。
func verifySignature(card string, p *parsed) error {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s", userId, appName, card, p.data, p.ts)

	sig, err := base64.StdEncoding.DecodeString(p.rsaB64)
	if err != nil {
		return fmt.Errorf("rsa 签名 base64 解码失败：%w", err)
	}
	if len(sig) != 256 {
		return fmt.Errorf("签名长度 %d 字节，RSA-2048 应为 256", len(sig))
	}

	block, _ := pem.Decode([]byte(publicKeyPEM))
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
	// PKCS#1 v1.5 填充（不是 PSS）
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("RSA 验签失败：连接可能被篡改，或公钥/应用名不匹配")
	}
	return nil
}

func checkWindow(p *parsed) error {
	var ts int64
	if _, err := fmt.Sscanf(p.ts, "%d", &ts); err != nil {
		return fmt.Errorf("响应时间戳非法")
	}
	drift := time.Now().Unix() - ts
	if drift < 0 {
		drift = -drift
	}
	if drift > window {
		return fmt.Errorf("时间偏差 %d 秒，请校准系统时间", drift)
	}
	return nil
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
	"trial_no_mac":         {"无法识别这台设备，请联系客服协助开通试用", "support"},
	"system_locked":        {"服务暂时不可用，请稍后重试", "retry"},
}

// ---------------------------------------------------------------- 主流程

// Verify 返回 (是否通过, 给用户看的提示)。
func Verify(card string) (bool, string) {
	mac, err := MachineCode()
	if err != nil {
		return false, "无法识别这台设备，请联系客服协助开通"
	}

	body, err := fetchBody(buildURL(card, mac, false, "go"))
	if err != nil {
		return false, fmt.Sprintf("网络连接失败：%v，请检查网络后重试", err)
	}

	p, err := parseResponse(body)
	if err != nil {
		return false, "响应解析失败：" + err.Error()
	}

	// 先验签，再解析业务态。顺序不能反。
	if err := verifySignature(card, p); err != nil {
		return false, "响应校验失败：" + err.Error()
	}
	if err := checkWindow(p); err != nil {
		return false, err.Error()
	}

	if p.data == "ok" {
		return true, "授权成功"
	}

	if strings.HasPrefix(p.data, "error|") {
		code := strings.TrimPrefix(p.data, "error|")
		if e, ok := errorMap[code]; ok {
			text := e[0]
			if e[1] == "support" {
				text += "\n机器码：" + mac
			}
			return false, text
		}
		return false, fmt.Sprintf("未知错误（%s），机器码：%s", code, mac)
	}

	return false, "未知响应：" + truncate(p.data, 80)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func main() {
	ok, msg := Verify(testCard)
	fmt.Println(msg)
	if !ok {
		os.Exit(1)
	}
}