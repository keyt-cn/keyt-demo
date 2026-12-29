// 卡密通（keyt.cn）Go 验证示例
//
// 运行（在 examples/go 目录下）：
//     go run ./verify
//
// 说明：网络验证必须联网；客户端只存卡密，不缓存验证结果。
package main

import (
	"fmt"
	"os"

	"keyt-demo/keyt"
)

func main() {
	ok, msg := keyt.Verify(keyt.TestCard)
	fmt.Println(msg)
	if !ok {
		os.Exit(1)
	}
}
