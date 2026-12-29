// 卡密通（keyt.cn）Go 服务端算法调用示例
//
// 运行（在 examples/go 目录下）：
//     go run ./algo_call
//
// 后台「服务端算法」页上传一个纯计算函数（入口固定 function ktr_algo($input, $ctx)）。
// 调用时客户端只发 input、收结果，算法代码永远不下发。
//
// 协议（POST JSON）：
//     POST https://www.keyt.cn/kami/<USER_ID>/algo_api.php
//     Content-Type: application/json
//     {"app":"应用名","card":"卡密","mac":"机器码","_n":"32位随机串","_t":Unix秒,"input":任意JSON}
//
// 成功响应：
//     {"ok":true,"result":<结果>,"result_b64":"<结果 JSON 文本的 Base64>",
//      "n":"<原样回显 _n>","ts":Unix秒,"alg":"RS256","rsa":"<Base64 签名>"}
// 失败响应：
//     {"ok":false,"code":"<错误码>","msg":"<说明>"}
//
// 必须验签后才使用结果：
//   1) ok === true、alg == "RS256"、rsa 非空；
//   2) n 与本次 _n 一致，|本机时间 - ts| <= 600；
//   3) 签名原文（7 段，用 | 连接）：
//        <USER_ID>|<APP_NAME>|<卡密>|algo|<本次 _n>|<响应 ts>|<result_b64>
//      用平台 RSA 公钥（PKCS#1 v1.5 + SHA-256）验签，Base64 解码后应为 256 字节；
//   4) 验签通过后，Base64 解码 result_b64 得到结果 JSON 文本——不要直接信任未验签的 result。
//
// 限制：同一卡密基础 30 次/分钟；不绑定卡按在线上限（max_online）放大，封顶 300 次/分钟；
//       同一 IP 300 次/分钟；后台「限流白名单」内的账号豁免次数限流；
//       单次执行 CPU <= 2 秒、内存 64MB、输入 <= 16KB、输出 <= 64KB；调用不扣卡密时长、不计心跳。
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"keyt-demo/keyt"
)

const (
	testCard = keyt.TestCard
	timeout  = 15 * time.Second
)

type algoRequest struct {
	App   string      `json:"app"`
	Card  string      `json:"card"`
	Mac   string      `json:"mac"`
	Nonce string      `json:"_n"`
	Ts    int64       `json:"_t"`
	Input interface{} `json:"input"`
}

type algoResponse struct {
	OK        bool            `json:"ok"`
	Code      string          `json:"code"`
	Msg       string          `json:"msg"`
	Result    json.RawMessage `json:"result"`
	ResultB64 string          `json:"result_b64"`
	N         string          `json:"n"`
	Ts        int64           `json:"ts"`
	Alg       string          `json:"alg"`
	RSA       string          `json:"rsa"`
}

// callAlgo 调用服务端算法。成功返回结果对象；失败返回带原因的错误。
func callAlgo(input interface{}, card, mac string) (interface{}, error) {
	nonce := keyt.NewNonce()
	payload := algoRequest{
		App:   keyt.AppName,
		Card:  card,
		Mac:   mac,
		Nonce: nonce,
		Ts:    time.Now().Unix(),
		Input: input,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("请求 JSON 编码失败：%v", err)
	}

	url := fmt.Sprintf("%s/%s/algo_api.php", keyt.APIBase, keyt.UserID)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "KeytAlgoDemo/1.0 (Go)")

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("网络连接失败：%v", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败：%v", err)
	}

	var j algoResponse
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("HTTP %d：响应不是合法 JSON：%s", resp.StatusCode, keyt.Truncate(string(raw), 160))
	}

	if !j.OK {
		code := j.Code
		if code == "" {
			code = "unknown"
		}
		return nil, fmt.Errorf("算法调用失败（%s）：%s", code, j.Msg)
	}

	// ---- 以下校验任何一步不通过，都不要使用结果 ----
	if j.N != nonce {
		return nil, fmt.Errorf("响应 n 与本次请求不一致（疑似重放）")
	}
	if j.Ts == 0 {
		return nil, fmt.Errorf("响应 ts 非法")
	}
	drift := time.Now().Unix() - j.Ts
	if drift < 0 {
		drift = -drift
	}
	if drift > keyt.Window {
		return nil, fmt.Errorf("响应时间戳与本机相差超过 %d 秒，请校准系统时间", keyt.Window)
	}
	if j.Alg != "RS256" || j.RSA == "" {
		return nil, fmt.Errorf("响应缺少 RSA 签名（alg/rsa）")
	}

	rawSig := fmt.Sprintf("%s|%s|%s|algo|%s|%d|%s",
		keyt.UserID, keyt.AppName, card, nonce, j.Ts, j.ResultB64)
	if err := keyt.VerifyRaw(rawSig, j.RSA); err != nil {
		return nil, fmt.Errorf("算法结果验签失败：%v", err)
	}

	// 验签通过后再解码 result_b64；result 字段只是方便查看，不作为可信数据
	resultJSON, err := base64.StdEncoding.DecodeString(j.ResultB64)
	if err != nil {
		return nil, fmt.Errorf("result_b64 不是合法 Base64：%v", err)
	}
	var result interface{}
	if err := json.Unmarshal(resultJSON, &result); err != nil {
		return nil, fmt.Errorf("result_b64 解码后不是合法 JSON：%v", err)
	}
	return result, nil
}

func main() {
	mac, err := keyt.MachineCode()
	if err != nil {
		fmt.Println("失败：无法获取机器码：" + err.Error())
		os.Exit(1)
	}

	result, err := callAlgo(map[string]interface{}{"hello": "world"}, testCard, mac)
	if err != nil {
		fmt.Println("失败：" + err.Error())
		os.Exit(1)
	}
	out, _ := json.Marshal(result)
	fmt.Println("算法返回：" + string(out))
}
