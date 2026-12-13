package main

import (
	"context"
	"flag"
	"fmt"
	"strconv"

	"vpskit/internal/app"
	"vpskit/internal/client"
	"vpskit/internal/model"
	"vpskit/internal/planner"
)

func subscriptionStatus(s *model.State) {
	if s.Subscription == nil {
		fmt.Println("在线订阅已关闭。")
		return
	}
	host, port := model.SubscriptionEndpoint(s)
	fmt.Printf("订阅 HTTPS %s:%d，入口 %s，建议刷新间隔 %d 小时。查看链接请用 subscription show。\n", host, port, model.SubscriptionListener(s), s.Subscription.RefreshHours())
}
func printSubscriptions(s *model.State) {
	urls := client.SubscriptionURLs(s)
	if len(urls) == 0 {
		fmt.Println("在线订阅未启用；使用 subscription enable 配置。")
		return
	}
	for _, kind := range []string{"sing-box", "Mihomo", "Base64", "URI"} {
		if kind != "sing-box" && !s.Nodes["reality"].Enabled && !s.Nodes["ws"].Enabled && (!s.Nodes["hy2"].Enabled || kind != "Mihomo" && s.HY2CA != "") {
			continue
		}
		fmt.Printf("%s 订阅：%s\n", kind, urls[kind])
	}
	fmt.Println("AnyTLS + REALITY 使用 sing-box；Mihomo/通用 URI 只包含其支持的协议。订阅地址包含访问令牌，请私密保存。")
}

func subscriptionWizard(s *model.State) error {
	if s.Subscription == nil {
		sub, err := model.NewSubscription()
		if err != nil {
			return err
		}
		s.Subscription = sub
	}
	sub := s.Subscription
	domain, port := model.SubscriptionEndpoint(s)
	if v := ask("订阅 HTTPS 域名（需解析到订阅入口）", domain); v != domain {
		sub.Domain = v
	}
	if port == 0 && sub.Port == 0 {
		sub.Port = 8443
	}
	var err error
	sub.Port, err = strconv.Atoi(ask("订阅本机端口（0 共用 REALITY/WS HTTPS）", strconv.Itoa(sub.Port)))
	if err != nil {
		return err
	}
	sub.ExternalPort, err = strconv.Atoi(ask("订阅公网映射端口（0 跟随本机；共用入口填0）", strconv.Itoa(sub.ExternalPort)))
	return err
}

// An omitted flag preserves the current value. Zero always means an explicit
// switch to sharing or inheritance, including on NAT hosts.
func subscriptionMenuFlags(s *model.State) []string {
	if sub := s.Subscription; sub != nil {
		subscriptionStatus(s)
		fmt.Printf("本机端口 %d，公网映射端口 %d。回车保留当前值。\n", sub.Port, sub.ExternalPort)
	}
	var args []string
	for _, item := range [][2]string{
		{"domain", "订阅域名（留空不变，输入 - 恢复默认）"},
		{"port", "订阅本机端口（留空不变，0 共用 REALITY/WS）"},
		{"external-port", "公网映射端口（留空不变，0 跟随）"},
		{"interval-hours", "建议刷新间隔（1–168 小时，留空不变）"},
	} {
		if v := ask(item[1], ""); v != "" {
			if item[0] == "domain" && v == "-" {
				v = ""
			}
			args = append(args, "--"+item[0]+"="+v)
		}
	}
	return args
}
func confirmEndpoint(before, after *model.State) bool {
	if before.Subscription == nil {
		return true
	}
	a, p := model.SubscriptionEndpoint(before)
	b, q := model.SubscriptionEndpoint(after)
	if a == b && p == q {
		return true
	}
	fmt.Printf("订阅入口将变更 %s:%d → %s:%d\n", a, p, b, q)
	return yes("旧地址可能失效，确认切换", false)
}
func subscriptionView(s *model.State) map[string]any {
	if s.Subscription == nil {
		return map[string]any{"enabled": false}
	}
	host, port := model.SubscriptionEndpoint(s)
	return map[string]any{"enabled": true, "domain": host, "port": s.Subscription.Port, "client_port": port, "listener": model.SubscriptionListener(s), "interval_hours": s.Subscription.RefreshHours()}
}
func subscriptionCommand(ctx context.Context, args []string) error {
	return runSubscription(ctx, args, nil)
}
func runSubscription(ctx context.Context, args []string, confirm func(*model.State, *model.State) bool) error {
	f := fs("subscription")
	domain := f.String("domain", "", "")
	port := f.Int("port", -1, "")
	external := f.Int("external-port", -1, "")
	source := f.String("config", "", "")
	out := f.String("out", "", "")
	interval := f.Int("interval-hours", 0, "")
	dry := f.Bool("dry-run", false, "")
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("subscription status|show|enable|rotate|disable")
	}
	action := pos[0]
	set := map[string]bool{}
	f.Visit(func(v *flag.Flag) { set[v.Name] = true })
	if set["config"] && *source == "" || set["out"] && *out == "" {
		return fmt.Errorf("文件路径不能为空")
	}
	if action == "status" || action == "show" {
		delete(set, "config")
		if len(set) != 0 {
			return fmt.Errorf("只读查询仅允许 --config")
		}
		s, err := readView(*source, false)
		if err != nil {
			return err
		}
		if action == "status" {
			subscriptionStatus(s)
		} else {
			printSubscriptions(s)
		}
		return nil
	}
	if action != "enable" && action != "rotate" && action != "disable" {
		return fmt.Errorf("unknown subscription action")
	}
	if action != "enable" && (set["domain"] || set["port"] || set["external-port"] || set["interval-hours"]) {
		return fmt.Errorf("endpoint flags require subscription enable")
	}
	if set["port"] && *port < 0 || set["external-port"] && *external < 0 || set["interval-hours"] && (*interval < 1 || *interval > 168) {
		return fmt.Errorf("端口必须为 0–65535，建议刷新时间为 1–168 小时")
	}
	if *out != "" && (*source == "" || *dry) || *source != "" && *out == "" && !*dry {
		return fmt.Errorf("离线修改需要 --config 配合 --out 或 --dry-run")
	}
	if *source == "" && !*dry {
		if err := requireRoot(); err != nil {
			return err
		}
		unlock, err := lockManager()
		if err != nil {
			return err
		}
		defer unlock()
	}
	s, err := readView(*source, true)
	if err != nil {
		return err
	}
	candidate, err := subscriptionCandidate(s, action, *domain, *port, *external)
	if err != nil {
		return err
	}
	if set["interval-hours"] {
		candidate.Subscription.IntervalHours = *interval
	}
	if set["domain"] {
		candidate.Subscription.Domain = *domain
	}
	if err = model.Validate(candidate); err != nil {
		return err
	}
	plan := planner.Preview(s, candidate, false)
	if *dry || confirm != nil {
		rotated := s.Subscription != nil && candidate.Subscription != nil && s.Subscription.Token != candidate.Subscription.Token
		if err := printView(map[string]any{"plan": plan, "before": subscriptionView(s), "after": subscriptionView(candidate), "link_rotated": rotated}); err != nil {
			return err
		}
		if *dry {
			return nil
		}
	}
	if *out != "" {
		data, err := model.Encode(candidate)
		if err != nil {
			return err
		}
		return writeNew(*out, data)
	}
	if plan.Scope == planner.Unchanged {
		subscriptionStatus(s)
		return nil
	}
	if confirm != nil && !confirm(s, candidate) {
		return nil
	}
	m, engine, err := manager()
	if err != nil {
		return err
	}
	if plan.Scope == planner.Subscription {
		if err = engine.ApplyLight(ctx, s, candidate); err != nil {
			return err
		}
		fmt.Println("订阅设置已更新，服务未重启。")
		subscriptionStatus(candidate)
		return nil
	}
	return activate(ctx, m, engine, candidate, false, "", "", "", "", app.Options{})
}

func subscriptionCandidate(s *model.State, action, domain string, port, external int) (*model.State, error) {
	s = model.Clone(s)
	switch action {
	case "disable":
		s.Subscription = nil
	case "rotate":
		if s.Subscription == nil {
			return nil, fmt.Errorf("subscription is not enabled")
		}
		fresh, err := model.NewSubscription()
		if err != nil {
			return nil, err
		}
		s.Subscription.Token = fresh.Token
	case "enable":
		if s.Subscription == nil {
			sub, err := model.NewSubscription()
			if err != nil {
				return nil, err
			}
			s.Subscription = sub
		}
		if domain != "" {
			s.Subscription.Domain = domain
		}
		if port != -1 {
			s.Subscription.Port = port
			if port == 0 && external == -1 {
				s.Subscription.ExternalPort = 0
			}
		}
		if external != -1 {
			s.Subscription.ExternalPort = external
		}
	}
	return s, model.Validate(s)
}
