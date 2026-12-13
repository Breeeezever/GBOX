package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"vpskit/internal/model"
)

func ask(label, def string) string {
	fmt.Printf("%s [%s]: ", label, def)
	line, e := input.ReadString('\n')
	if e != nil {
		panic(cancelInput{})
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

type cancelInput struct{}

func yes(label string, def bool) bool {
	v := "n"
	if def {
		v = "y"
	}
	for {
		switch strings.ToLower(ask(label+" (y/n)", v)) {
		case "y", "yes", "是":
			return true
		case "n", "no", "否":
			return false
		default:
			fmt.Println("请输入 y/yes/是 或 n/no/否。")
		}
	}
}
func wizard(old *model.State) (result *model.State, err error) {
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(cancelInput); ok {
				err = errors.New("输入已取消")
			} else {
				panic(v)
			}
		}
	}()
	s := model.Clone(old)
	s.Server = ask("VPS IP 或直连域名", s.Server)
	s.Domain = ask("自己的直连域名", s.Domain)
	s.IPv6 = yes("启用公网 IPv6（须自己验证路由）", s.IPv6)
	for _, kind := range model.Kinds {
		n := s.Nodes[kind]
		n.Enabled = yes("启用 "+kind, n.Enabled)
		if !n.Enabled {
			continue
		}
		n.Name = ask(kind+" 节点名称", n.Name)
		n.Port, err = strconv.Atoi(ask(kind+" 本机监听端口", strconv.Itoa(n.Port)))
		if err != nil {
			return nil, err
		}
		n.ExternalPort, err = strconv.Atoi(ask(kind+" 公网映射端口（0 跟随监听端口）", strconv.Itoa(n.ExternalPort)))
		if err != nil {
			return nil, err
		}
		if kind != "hy2" {
			if fp := ask(kind+" 客户端指纹", model.EffectiveFingerprint(s, n)); fp != model.EffectiveFingerprint(s, n) {
				n.Fingerprint = fp
			}
		}
		if kind == "reality" || kind == "anytls" {
			t := model.EffectiveTarget(s, kind)
			own := yes(kind+" REALITY 使用自己的站点", t.Mode == "self")
			if own {
				if t.Mode != "self" {
					n.Target = &model.Target{Mode: "self"}
				}
			} else {
				target := &model.Target{Mode: "external", Server: ask("目标连接域名/IP", t.Server), SNI: ask("目标 SNI", t.SNI)}
				port := 443
				if t.Mode == "external" && t.Port != 0 {
					port = t.Port
				}
				target.Port, err = strconv.Atoi(ask("目标端口", strconv.Itoa(port)))
				if *target != t {
					n.Target = target
				}
				if err != nil {
					return nil, err
				}
			}
		}
	}
	for _, kind := range []string{"reality", "anytls"} {
		if n := s.Nodes[kind]; n.Enabled && model.EffectiveTarget(s, kind).Mode == "self" {
			s.FallbackPort, err = strconv.Atoi(ask("自己的 REALITY 站点内部端口", strconv.Itoa(s.FallbackPort)))
			if err != nil {
				return nil, err
			}
			break
		}
	}
	w := s.Nodes["ws"]
	if w.Enabled {
		s.WSInnerPort, err = strconv.Atoi(ask("WS 内部端口", strconv.Itoa(s.WSInnerPort)))
		if err != nil {
			return nil, err
		}
		w.CDN = yes("WS 使用 Cloudflare CDN", w.CDN)
		w.Host = ask("WS 域名（CDN 使用独立子域名）", w.Host)
		if path := ask("WS 路径（留空保留现有值）", ""); path != "" {
			w.Path = path
		}
	}
	h := s.Nodes["hy2"]
	if h.Enabled {
		if yes("开启 HY2 跳跃", h.Hop != "") {
			hop := h.Hop
			if hop == "" {
				hop = "20000-20100"
			}
			h.Hop = ask("跳跃范围", hop)
			h.HopSeconds, err = strconv.Atoi(ask("跳跃间隔秒", strconv.Itoa(h.HopSeconds)))
			if err != nil {
				return nil, err
			}
		} else {
			h.Hop = ""
		}
		h.Obfs = ask("HY2 混淆 none/salamander", h.Obfs)
		if h.Obfs == "salamander" {
			file := ask("混淆密码文件路径（600权限；回车保留现有随机密码）", "")
			if file != "" {
				h.ObfsPassword, err = secretFile(file)
				if err != nil {
					return nil, err
				}
			}
		}
	}
	if yes("启用 HTTPS 在线订阅", s.Subscription != nil) {
		if err := subscriptionWizard(s); err != nil {
			return nil, err
		}
	} else {
		s.Subscription = nil
	}
	s.CertificateMode = ask("证书模式 cloudflare/files", s.CertificateMode)
	if s.CertificateMode == "cloudflare" && model.NeedsCert(s) {
		s.Email = ask("ACME 邮箱", s.Email)
	}
	if s.CertificateMode == "files" && s.Nodes["hy2"].Enabled {
		if path := ask("HY2 私有根证书路径（留空保留，输入 - 清除）", ""); path == "-" {
			s.HY2CA = ""
		} else if path != "" {
			if err = loadCA(s, path); err != nil {
				return nil, err
			}
		}
	}
	if s.CertificateMode == "cloudflare" && s.HY2CA != "" && yes("切换自动签发并移除 HY2 私有根证书", false) {
		s.HY2CA = ""
	}
	return s, model.Validate(s)
}
func menu(ctx context.Context) (err error) {
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(cancelInput); ok {
				err = errors.New("输入已取消")
			} else {
				panic(v)
			}
		}
	}()
	for {
		fmt.Printf(`
GBOX %s  ·  VPSKit
  部署    1 安装或修改    2 状态      4 诊断        5 日志
  节点   14 协议与端口    3 导出     16 在线订阅   11 轮换凭据
  域名   18 域名与证书   15 CF 授权  19 证书检查    6 续期
  升级   17 检查与更新   10 指定核心  7 BBR        20 系统内核
  恢复    8 加密备份      9 新机恢复 13 事务恢复   12 卸载
          0 退出
`, model.Version)
		v := ask("选择", "0")
		cmd := map[string]string{"1": "configure", "2": "status", "3": "export", "4": "doctor", "5": "logs", "6": "renew", "7": "bbr", "8": "backup", "9": "restore", "10": "upgrade", "11": "rotate", "12": "uninstall", "13": "recover", "14": "node", "15": "cf", "16": "subscription", "17": "update", "18": "domain", "19": "cert", "20": "kernel"}[v]
		if v == "0" {
			return nil
		}
		if cmd == "" {
			continue
		}
		args := []string{cmd}
		switch cmd {
		case "update":
			action := ask("更新 check/core/manager/all", "check")
			if action == "check" {
				args = append(args, action)
				break
			}
			if action != "core" && action != "manager" && action != "all" {
				fmt.Fprintln(os.Stderr, "无效更新范围")
				continue
			}
			o, err := parseUpdate([]string{action})
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				continue
			}
			err = runUpdate(ctx, o, func() bool { return yes("应用以上版本并重启相关服务", false) })
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				continue
			}
			return nil
		case "kernel":
			args = append(args, ask("系统内核 status/update", "status"))
			if args[1] == "update" {
				if err := run(ctx, args); err != nil {
					fmt.Fprintln(os.Stderr, err)
					continue
				}
				if !yes("用发行版软件源升级内核包，稍后自行重启", false) {
					continue
				}
				args = append(args, "--yes")
			}
		case "domain":
			args = append(args, ask("域名 show/check/set", "show"))
			if args[1] == "set" {
				for _, field := range [][2]string{{"server", "节点地址"}, {"domain", "主域名"}, {"ws-domain", "WS 域名"}, {"sub-domain", "订阅域名"}, {"certificate-mode", "证书模式 files/cloudflare"}, {"email", "ACME 邮箱"}, {"hy2-ca-file", "HY2 私有根证书路径"}} {
					if v := ask(field[1]+"（留空不变）", ""); v != "" {
						args = append(args, "--"+field[0], v)
					}
				}
				if yes("移除 HY2 私有根证书", false) {
					args = append(args, "--clear-hy2-ca")
				}
				if err := run(ctx, append(append([]string{}, args...), "--dry-run")); err != nil {
					fmt.Fprintln(os.Stderr, err)
					continue
				}
				if !yes("应用域名和证书配置", false) {
					continue
				}
				if chain := ask("完整证书链路径（留空复用或自动签发）", ""); chain != "" {
					args = append(args, "--chain-file", chain, "--key-file", ask("私钥路径", ""))
				}
			}
		case "cert":
			args = append(args, "status")
		case "subscription":
			action := ask("订阅 status/show/enable/rotate/disable", "status")
			args = append(args, action)
			if action == "enable" {
				current, err := readView("", true)
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					continue
				}
				flags := subscriptionMenuFlags(current)
				if err := runSubscription(ctx, append([]string{action}, flags...), confirmEndpoint); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
				continue
			}
			if (action == "disable" || action == "rotate") && !yes("旧订阅地址将失效，继续操作", false) {
				continue
			}
		case "cf":
			action := ask("Cloudflare login/check/status/logout", "status")
			args = append(args, action)
			if action == "check" {
				args = append(args, "--token-file", ask("Token 文件路径（不保存）", ""))
			}
			if action != "logout" {
				if domain := ask("证书域名（留空使用已保存配置）", ""); domain != "" {
					args = append(args, "--domain", domain)
				}
			}
		case "node":
			kind := ask("协议 reality/anytls/ws/hy2", "reality")
			action := ask("1 启用  2 停用  3 端口  4 名称  5 指纹  6 HY2 跳跃  7 公网映射端口  8 HY2 混淆  9 WS 参数  10 REALITY 目标", "1")
			args = append(args, kind)
			switch action {
			case "1":
				args = append(args, "--enabled=true")
			case "2":
				args = append(args, "--enabled=false")
			case "3":
				args = append(args, "--port", ask("监听端口", ""))
			case "4":
				args = append(args, "--name", ask("节点名称", ""))
			case "5":
				args = append(args, "--fingerprint", ask("指纹（留空继承全局设置）", ""))
			case "7":
				args = append(args, "--external-port", ask("公网映射端口（0 跟随监听端口）", "0"))
			case "6":
				args = append(args, "--hop", ask("UDP 范围 START-END（逗号分隔，留空关闭跳跃）", ""))
				if v := ask("间隔秒数（5–600，留空不变）", ""); v != "" {
					args = append(args, "--hop-seconds", v)
				}
			case "8":
				args = append(args, "--obfs", ask("HY2 混淆 none/salamander", "none"))
			case "9":
				if v := ask("WS Host（留空不变）", ""); v != "" {
					args = append(args, "--host", v)
				}
				if v := ask("WS 路径（留空不变）", ""); v != "" {
					args = append(args, "--path", v)
				}
				if v := ask("CDN true/false（留空不变）", ""); v != "" {
					args = append(args, "--cdn="+v)
				}
			case "10":
				mode := ask("目标 self/inherit/external", "inherit")
				args = append(args, "--target", mode)
				if mode == "external" {
					sni := ask("SNI", "")
					args = append(args, "--sni", sni, "--target-server", ask("目标主机", sni), "--target-port", ask("目标端口", "443"))
				}
			default:
				continue
			}
			if e := run(ctx, append(append([]string{}, args...), "--dry-run")); e != nil {
				fmt.Fprintln(os.Stderr, e)
				continue
			}
			if !yes("按以上预览应用修改", false) {
				continue
			}
		case "bbr":
			args = append(args, ask("BBR on/off/status", "status"))
		case "backup":
			args = append(args, ask("加密备份保存路径", "vpskit.backup"))
		case "restore":
			args = append(args, ask("加密备份文件", "vpskit.backup"), "--server", ask("新 VPS 地址", ""))
			if file := ask("Cloudflare Token 文件路径（可留空）", ""); file != "" {
				args = append(args, "--token-file", file)
			}
		case "upgrade":
			args = append(args, ask("目标 sing-box 稳定版本", model.CoreVersion))
		case "rotate":
			kind := ask("轮换 reality/anytls/ws/hy2/all", "")
			if kind == "" || !yes("轮换 "+kind+" 的凭据，相关客户端需要重新导入，确认继续", false) {
				continue
			}
			args = append(args, kind)
		case "uninstall":
			if !yes("卸载 VPSKit 服务与程序", false) {
				continue
			}
			args = append(args, "--yes")
			if yes("同时永久删除配置、凭据、导出和网站", false) {
				args = append(args, "--purge")
			}
		}
		if e := run(ctx, args); e != nil {
			fmt.Fprintln(os.Stderr, e)
		} else if cmd == "uninstall" {
			return nil
		}
	}
}
