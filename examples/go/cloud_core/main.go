// 卡密通（keyt.cn）Go 云端核心下发示例
//
// 运行（在 examples/go 目录下）：
//     go run ./cloud_core
//
// 重要说明：Go 不在平台 10 种云端核心语言之内
// （python / csharp / cpp / java / android / js / lua / php / wasm / data）。
// Go 客户端有两种做法：
//   1) 取 data 类核心（JSON / 文本 / 配置 / 词表），_lang=data —— 本示例演示这一种；
//   2) 把算法放到「服务端算法」，Go 只发输入收结果 —— 见 examples/go/algo_call。
//
// 响应中的业务数据 data 形如：
//     ok|valid|30|43200|n=<nonce>|core=<base64>|core_lang=data|core_sha=<sha256>
//   core=（必填）：核心内容 Base64
//   core_lang=：语言标识，必须与请求的 _lang 一致
//   core_sha=：core 解码后原始字节的 SHA-256（hex），用于完整性核对
//
// 限制：同一卡密 60 秒内最多下发 10 次；取不到核心时必须显式失败/降级，不能静默跳过。
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"keyt-demo/keyt"
)

const (
	testCard = keyt.TestCard
	coreLang = "data" // 改成你在后台上传的核心类型（Go 客户端建议 data）
)

// extractCore 从验签通过后的 data 里拆出核心内容。
// 没有 core 段时返回 nil, "" , nil（由调用方显式降级）。
func extractCore(data, expectedLang string) (raw []byte, lang string, err error) {
	var coreB64, coreLang, coreSha string
	for _, seg := range strings.Split(data, "|") {
		switch {
		case strings.HasPrefix(seg, "core="):
			coreB64 = seg[5:]
		case strings.HasPrefix(seg, "core_lang="):
			coreLang = seg[10:]
		case strings.HasPrefix(seg, "core_sha="):
			coreSha = seg[9:]
		}
	}

	if coreB64 == "" {
		return nil, "", nil
	}

	raw, err = base64.StdEncoding.DecodeString(coreB64)
	if err != nil {
		return nil, "", fmt.Errorf("core 内容不是合法 Base64：%v", err)
	}
	if coreLang != "" && coreLang != expectedLang {
		return nil, "", fmt.Errorf("核心语言不匹配：请求 %s，服务端返回 %s", expectedLang, coreLang)
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if coreSha != "" && !strings.EqualFold(coreSha, actual) {
		return nil, "", fmt.Errorf("核心完整性校验失败（core_sha 不一致）")
	}
	if coreLang == "" {
		coreLang = expectedLang
	}
	return raw, coreLang, nil
}

func main() {
	mac, err := keyt.MachineCode()
	if err != nil {
		fmt.Println("无法识别这台设备，请联系客服协助开通")
		os.Exit(1)
	}

	// 首次验证直接带 _core=1：验证成功时核心随同一条响应一起下发（只发一次请求）
	rawURL, nonce := keyt.BuildURL(testCard, mac, true, coreLang)
	body, err := keyt.Fetch(rawURL)
	if err != nil {
		fmt.Println("网络连接失败：" + err.Error())
		os.Exit(1)
	}

	p, err := keyt.ParseResponse(body)
	if err != nil {
		fmt.Println("响应解析失败：" + err.Error())
		os.Exit(1)
	}
	// 先验签，再解析 data
	if err := keyt.VerifySignature(testCard, p); err != nil {
		fmt.Println("响应校验失败：" + err.Error())
		os.Exit(1)
	}
	if err := keyt.CheckWindow(p); err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}
	if !keyt.HasNonce(p.Data, nonce) {
		fmt.Println("响应与本次请求不匹配（疑似重放），请重试")
		os.Exit(1)
	}

	parts := strings.Split(p.Data, "|")
	if parts[0] != "ok" {
		code := "unknown"
		if len(parts) > 1 {
			code = parts[1]
		}
		fmt.Printf("验证未通过：%s\n", code)
		os.Exit(1)
	}

	raw, lang, err := extractCore(p.Data, coreLang)
	if err != nil {
		fmt.Println("核心提取失败：" + err.Error())
		os.Exit(1)
	}
	if len(raw) == 0 {
		// 显式降级：不能静默跳过，否则等于给了一个「没传核心就绕过」的后门
		fmt.Println("未取到核心内容：请确认后台已为当前应用上传 data 核心（或稍等几秒重试）")
		os.Exit(1)
	}

	fmt.Printf("核心校验通过（%s），长度 %d 字节\n", lang, len(raw))
	fmt.Println("核心内容预览：" + keyt.Truncate(string(raw), 300))
}
