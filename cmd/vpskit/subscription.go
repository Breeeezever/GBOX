package main

import (
	"context"
	"fmt"
	"strconv"

	"vpskit/internal/app"
	"vpskit/internal/client"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

func printSubscriptions(s *model.State) {
	urls := client.SubscriptionURLs(s)
	if len(urls) == 0 {
		fmt.Println("在线订阅未启用；使用 subscription enable 配置。")
		return
	}
	for _, kind := range []string{"sing-box", "Mihomo", "Base64", "URI"} {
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
	sub.Domain = ask("订阅 HTTPS 域名（需解析到订阅入口）", domain)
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

func subscriptionCommand(ctx context.Context, args []string) error {
	f := fs("subscription")
	domain := f.String("domain", "", "")
	port := f.Int("port", -1, "")
	external := f.Int("external-port", -1, "")
	source := f.String("config", "", "")
	out := f.String("out", "", "")
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("subscription requires show, enable, rotate or disable")
	}
	action := pos[0]
	switch action {
	case "show", "enable", "rotate", "disable":
	default:
		return fmt.Errorf("unknown subscription action")
	}
	if action != "enable" && (*domain != "" || *port != -1 || *external != -1) {
		return fmt.Errorf("endpoint flags require subscription enable")
	}
	if (*source == "") != (*out == "") && action != "show" {
		return fmt.Errorf("offline changes require both --config and --out")
	}
	if action == "show" && *out != "" {
		return fmt.Errorf("show does not accept --out")
	}
	if *source != "" {
		s, err := model.Load(*source)
		if err != nil {
			return err
		}
		if action == "show" {
			if err := model.Validate(s); err != nil {
				return err
			}
			printSubscriptions(s)
			return nil
		}
		candidate, err := subscriptionCandidate(s, action, *domain, *port, *external)
		if err != nil {
			return err
		}
		data, err := model.Encode(candidate)
		if err != nil {
			return err
		}
		return store.Atomic(*out, data, 0600)
	}
	if err := requireRoot(); err != nil {
		return err
	}
	m, engine, err := manager()
	if err != nil {
		return err
	}
	unlock, err := lockManager()
	if err != nil {
		return err
	}
	defer unlock()
	if err := engine.Recover(ctx); err != nil {
		return err
	}
	if action == "show" {
		s, err := committed()
		if err != nil {
			return err
		}
		printSubscriptions(s)
		return nil
	}
	s, err := nodeBase()
	if err != nil {
		return err
	}
	candidate, err := subscriptionCandidate(s, action, *domain, *port, *external)
	if err != nil {
		return err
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
		}
		if external != -1 {
			s.Subscription.ExternalPort = external
		}
	}
	return s, model.Validate(s)
}
