// 卡密通（keyt.cn）Go 心跳示例
//
// 运行（在 examples/go 目录下）：
//     go run ./heartbeat
//
// 心跳是续租，不是打招呼：
//   - 间隔 55 秒（不低于 50 秒）
//   - 失败按 5 / 15 / 30 秒退避
//   - 连续失败 5 次退出（可配置 3–5 次）
//
// 55 秒的来源：
//   - 服务端在线判定阈值 ONLINE_THRESHOLD = 120 秒：最后一次心跳 120 秒内算在线；
//   - 后台「验证限制」开启后，同一机器码冷却 HEARTBEAT_COOLDOWN = 49 秒；
//   - 55 秒既大于 49 秒冷却，又给 120 秒阈值留出约一次失败重试的余量（>=50 秒即可）。
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"keyt-demo/keyt"
)

const (
	testCard = keyt.TestCard
	interval = 55 // 秒
	maxFails = 5  // 连续失败上限
)

var backoff = []int{5, 15, 30} // 失败后的等待序列

// beat 发一次心跳并完成验签、时间窗与 nonce 回带校验。
func beat(card string) (string, error) {
	mac, err := keyt.MachineCode()
	if err != nil {
		return "", err
	}

	rawURL, nonce := keyt.BuildURL(card, mac, false, "go") // 心跳不带 _core / _lang
	body, err := keyt.Fetch(rawURL)
	if err != nil {
		return "", err
	}

	p, err := keyt.ParseResponse(body)
	if err != nil {
		return "", err
	}
	if err := keyt.VerifySignature(card, p); err != nil { // 先验签
		return "", err
	}
	if err := keyt.CheckWindow(p); err != nil {
		return "", err
	}
	if !keyt.HasNonce(p.Data, nonce) {
		return "", fmt.Errorf("响应与本次请求不匹配（疑似重放）")
	}
	return p.Data, nil
}

func lost(msg string) {
	fmt.Println("【授权失效】" + msg)
	os.Exit(1)
}

func main() {
	fails := 0

	for {
		wait := interval
		data, err := beat(testCard)

		if err == nil {
			parts := strings.Split(data, "|")
			if len(parts) > 0 && parts[0] == "ok" {
				fails = 0
			} else if len(parts) > 1 && parts[0] == "error" {
				code := parts[1]
				if code == "too_frequent" {
					// 频率保护属于临时失败：等下一个正常周期再试，不累计失败次数
					fmt.Println("【提示】心跳过于频繁，将在下一周期重试")
					wait = interval
				} else {
					// 授权类错误（expired / banned / online_limit_reached / device_mismatch 等）：立即失效
					lost(fmt.Sprintf("授权已失效（%s），请检查卡密状态", code))
				}
			} else {
				lost("未知响应：" + keyt.Truncate(data, 80))
			}
		} else {
			fails++
			wait = backoff[len(backoff)-1]
			if fails-1 < len(backoff) {
				wait = backoff[fails-1]
			}

			// 第 1 次失败只提示，不拦功能；第 3 次开始提示要拦
			if fails == 1 {
				fmt.Println("【提示】网络连接不稳定，正在重试…")
			} else if fails >= 3 {
				fmt.Println("【提示】网络连接失败，请检查网络后重试")
			}

			if fails >= maxFails {
				lost(fmt.Sprintf("无法连接验证服务器（连续 %d 次失败）", fails))
			}
		}

		time.Sleep(time.Duration(wait) * time.Second)
	}
}
