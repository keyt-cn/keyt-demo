// 卡密通（keyt.cn）Go 自助解绑示例
//
// 运行（在 examples/go 目录下）：
//     go run ./self_unbind
//
// 说明：用户换设备时调用 act=self_unbind 解除卡密绑定，随后可在新设备重新验证。
// 是否允许自助解绑、是否扣时长、每日免费次数/每日次数由开发者后台配置；
// 卡密未开启「自助解绑」开关时返回 unbind_disabled，客户端提示联系管理员开启。
package main

import (
	"fmt"
	"os"

	"keyt-demo/keyt"
)

func main() {
	ok, msg := keyt.SelfUnbind(keyt.TestCard)
	if ok {
		fmt.Println("解绑成功：" + msg)
		return
	}
	fmt.Println("解绑失败：" + msg)
	os.Exit(1)
}
