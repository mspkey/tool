package sdk

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/mspkey/tool/msp"
)

// GetDevID 获取设备ID
func GetDevID() string {
	id := msp.DeviceID{}
	address := id.GetMac()
	e := msp.Encrypt{}
	return e.Md5Encrypt(address[0])
}

// pingServer 检测服务器是否可用
// 服务端路由: POST /api/v1/Ping → {"Msg":"服务可用OK", "Time":...}
func pingServer(IP string) error {
	scheme := "http"
	if strings.Contains(IP, ":443") {
		scheme = "https"
	}
	URL := scheme + "://" + IP + "/api/v1/Ping"

	resp, err := http.Post(URL, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if strings.Contains(string(body), "服务可用OK") {
		return nil
	}
	return errors.New("服务器连接不可用")
}

// resolveHost 将域名解析为 IP 地址列表
func resolveHost(host string) ([]string, error) {
	ips, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("DNS 解析失败 %s: %w", host, err)
	}
	return ips, nil
}

// loadBalancing 负载均衡
// 如果传入的不是 LockHost，直接返回原 IP。
// 如果是 LockHost，依次尝试:
//  1. pro.msplock.vip:443 和 pro.msplock.vip:7880
//  2. v1 ~ v7.msplock.vip:8820（DNS 解析后逐个 ping）
// 找到第一个可用的即返回。
func loadBalancing(IP string) (string, error) {
	// 非群主服务器，直接返回
	if IP != LockHost {
		return IP, nil
	}

	// 第一梯队：pro.msplock.vip 两个端口
	proHosts := []string{"pro.msplock.vip:443", "pro.msplock.vip:7880"}
	for _, h := range proHosts {
		if err := pingServer(h); err == nil {
			return h, nil
		}
	}

	// 第二梯队：v1 ~ v7.msplock.vip:8820
	for i := 1; i <= 7; i++ {
		host := fmt.Sprintf("v%d.msplock.vip", i)
		ips, err := resolveHost(host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			target := ip + ":8820"
			if err := pingServer(target); err == nil {
				return target, nil
			}
		}
	}

	return "", errors.New("所有服务器均不可用")
}
