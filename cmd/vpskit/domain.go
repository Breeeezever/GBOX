package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"vpskit/internal/app"
	"vpskit/internal/cert"
	"vpskit/internal/model"
	"vpskit/internal/planner"
)

func printView(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func loadCA(s *model.State, path string) error {
	data, err := readSource(path, 64<<10)
	if err != nil {
		return err
	}
	if _, err = model.ParseHY2CA(string(data)); err != nil {
		return err
	}
	s.HY2CA = string(data)
	return nil
}
func readView(source string, editable bool) (*model.State, error) {
	if source != "" {
		s, err := model.Load(source)
		if err != nil {
			return nil, err
		}
		return s, model.Validate(s)
	}
	if err := requireRoot(); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(paths.Data, "transaction")); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("请先执行 vpskit recover")
	}
	if editable {
		return nodeBase()
	}
	return committed()
}
func certificateCommand(args []string) error {
	f := fs("cert")
	config := f.String("config", "", "")
	chain := f.String("chain-file", "", "")
	key := f.String("key-file", "", "")
	system := f.Bool("system-trust", false, "")
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("cert status | cert check --config FILE --chain-file FILE --key-file FILE")
	}
	switch pos[0] {
	case "check":
		if *config == "" || *chain == "" || *key == "" {
			return errors.New("cert check 需要配置、证书链与私钥文件")
		}
	case "status":
		if *config != "" || *chain != "" || *key != "" {
			return errors.New("本地文件请使用 cert check")
		}
		*chain, *key = paths.Cert(), paths.Key()
	default:
		return errors.New("cert status|check")
	}
	s, err := readView(*config, false)
	if err != nil {
		return err
	}
	if !model.NeedsCert(s) && pos[0] == "status" {
		fmt.Println("当前配置无需本地证书。")
		return nil
	}
	report, err := cert.InspectFiles(s, *chain, *key, *system)
	if err != nil {
		return err
	}
	return printView(report)
}

func domainView(s *model.State) map[string]any {
	domain, port := model.SubscriptionEndpoint(s)
	return map[string]any{
		"server": s.Server, "domain": s.Domain, "ws_domain": s.Nodes["ws"].Host,
		"subscription_domain": domain, "subscription_port": port,
		"certificate_mode": s.CertificateMode, "certificate_names": model.CertDomains(s),
		"hy2_private_ca": s.HY2CA != "", "email_configured": s.Email != "",
	}
}
func domainCommand(ctx context.Context, args []string) error {
	f := fs("domain")
	source := f.String("config", "", "")
	out := f.String("out", "", "")
	dry := f.Bool("dry-run", false, "")
	token := f.String("token-file", "", "")
	chain := f.String("chain-file", "", "")
	key := f.String("key-file", "", "")
	ca := f.String("hy2-ca-file", "", "")
	clearCA := f.Bool("clear-hy2-ca", false, "")
	fields := map[string]*string{}
	for _, name := range []string{"server", "domain", "ws-domain", "sub-domain", "certificate-mode", "email"} {
		fields[name] = f.String(name, "", "")
	}
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "show" && pos[0] != "check" && pos[0] != "set" {
		return errors.New("domain show|check|set")
	}
	seen := map[string]bool{}
	f.Visit(func(v *flag.Flag) { seen[v.Name] = true })
	if seen["config"] && *source == "" || seen["out"] && *out == "" || seen["hy2-ca-file"] && *ca == "" || seen["token-file"] && *token == "" || seen["chain-file"] && *chain == "" || seen["key-file"] && *key == "" {
		return errors.New("文件路径不能为空")
	}
	if pos[0] != "set" {
		delete(seen, "config")
		if len(seen) != 0 {
			return errors.New("domain show/check 仅接受 --config")
		}
		s, err := readView(*source, false)
		if err != nil {
			return err
		}
		if pos[0] == "check" {
			return domainCheck(ctx, s)
		}
		return printView(domainView(s))
	}
	if *ca != "" && *clearCA || (*chain == "") != (*key == "") || *token != "" && *chain != "" {
		return errors.New("证书输入冲突，或未同时提供证书链和私钥")
	}
	if *out != "" && (*source == "" || *dry) || *source != "" && *out == "" && !*dry {
		return errors.New("离线配置请使用 --config 配合 --out 或 --dry-run")
	}
	if (*source != "" || *dry) && (seen["token-file"] || seen["chain-file"] || seen["key-file"]) {
		return errors.New("离线预览不接受签发凭据，请用 cert check 核验证书")
	}
	hasEdit := *clearCA || *ca != "" || *chain != ""
	for name := range fields {
		hasEdit = hasEdit || seen[name]
	}
	if !hasEdit {
		return errors.New("没有指定域名或证书修改项")
	}
	if *source == "" && !*dry {
		if err = requireRoot(); err != nil {
			return err
		}
		unlock, err := lockManager()
		if err != nil {
			return err
		}
		defer unlock()
	}
	base, err := readView(*source, true)
	if err != nil {
		return err
	}
	s := model.Clone(base)
	for name, value := range fields {
		if !seen[name] {
			continue
		}
		switch name {
		case "domain":
			s.Domain = *value
		case "server":
			s.Server = *value
		case "ws-domain":
			if !s.Nodes["ws"].Enabled {
				return errors.New("请先启用 WS，或使用 node ws --enabled=true --host DOMAIN")
			}
			s.Nodes["ws"].Host = *value
		case "sub-domain":
			if s.Subscription == nil {
				return errors.New("请先启用订阅")
			}
			s.Subscription.Domain = *value
		case "email":
			s.Email = *value
		case "certificate-mode":
			s.CertificateMode = *value
		}
	}
	if *clearCA {
		s.HY2CA = ""
	}
	if *ca != "" {
		if err = loadCA(s, *ca); err != nil {
			return err
		}
	}
	if err = model.Validate(s); err != nil {
		return err
	}
	plan := planner.Preview(base, s, *token != "" || *chain != "")
	if err = printView(map[string]any{"plan": plan, "before": domainView(base), "after": domainView(s), "email_changed": base.Email != s.Email, "ca_changed": base.HY2CA != s.HY2CA}); err != nil {
		return err
	}
	if *dry {
		return nil
	}
	if *out != "" {
		b, err := model.Encode(s)
		if err != nil {
			return err
		}
		return writeNew(*out, b)
	}
	if plan.Scope == planner.Unchanged {
		return nil
	}
	m, engine, err := manager()
	if err != nil {
		return err
	}
	return activate(ctx, m, engine, s, false, *token, "", *chain, *key, app.Options{})
}
