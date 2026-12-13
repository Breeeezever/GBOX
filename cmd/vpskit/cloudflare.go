package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/term"
	"vpskit/internal/cert"
	"vpskit/internal/model"
)

// The secret is read from the controlling terminal, never from buffered stdin
// (which may be piped or have input echo enabled). Automation uses --token-file.
func promptCloudflareToken() (string, error) {
	fmt.Println("在 Cloudflare 创建自定义 API Token：仅包含目标 Zone，权限 Zone → Zone → Read、Zone → DNS → Edit。")
	fmt.Println("创建入口：https://dash.cloudflare.com/profile/api-tokens")
	fmt.Println("选择 1 隐藏输入 API Token，或 2 从私密文件导入。")
	switch ask("凭据来源", "1") {
	case "2":
		return cert.CloudflareTokenFile(ask("Token 文件路径（600 权限）", ""))
	case "1":
	default:
		return "", errors.New("请选择 1 或 2")
	}
	device := "/dev/tty"
	if runtime.GOOS == "windows" {
		device = "CONIN$"
	}
	tty, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("无交互终端，请使用 cf login --token-file FILE --domain DOMAIN")
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return "", errors.New("无法关闭输入回显，请使用 --token-file")
	}
	fmt.Fprint(os.Stderr, "Cloudflare API Token（不回显）: ")
	value, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", errors.New("读取 Token 已取消")
	}
	return string(value), nil
}

// A login is deliberately independent from service activation. Failed online
// checks never replace the saved credential. All output is credential-free.
func loginCloudflare(ctx context.Context, p model.Paths, domains []string, file string, replace bool, o cert.Options, prompt func() (string, error), out io.Writer) error {
	return authorizeCloudflare(ctx, p, domains, file, replace, o, prompt, out, func(token string) error { return cert.SaveCloudflareToken(p, token) })
}
func authorizeCloudflare(ctx context.Context, p model.Paths, domains []string, file string, replace bool, o cert.Options, prompt func() (string, error), out io.Writer, accept func(string) error) error {
	check := func(token string) ([]cert.CloudflareZone, error) {
		options := o
		options.Token = token
		return cert.CheckCloudflare(ctx, domains, options)
	}
	report := func(zones []cert.CloudflareZone) {
		for _, zone := range zones {
			fmt.Fprintf(out, "%s → Cloudflare Zone %s\n", zone.Domain, zone.Name)
		}
		fmt.Fprintln(out, "Zone 与 DNS 读取检查通过；DNS Edit 将在实际 DNS01 签发时验证。现有 DNS 记录未修改。")
	}
	if !replace && file == "" {
		if token, err := cert.LoadCloudflareToken(p); err == nil {
			zones, err := check(token)
			if err == nil {
				report(zones)
				fmt.Fprintln(out, "已复用保存的 Cloudflare 授权。")
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Fprintf(out, "保存的授权检查失败：%v\n", err)
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(out, "保存的授权文件不可用，请重新提供。")
		}
	}
	var token string
	var err error
	if file != "" {
		token, err = cert.CloudflareTokenFile(file)
	} else if prompt != nil {
		token, err = prompt()
	} else {
		return errors.New("需要 Cloudflare Token；使用 --token-file 或交互授权")
	}
	if err != nil {
		return err
	}
	zones, err := check(token)
	if err != nil {
		return err
	}
	if err := accept(token); err != nil {
		return err
	}
	report(zones)

	return nil
}

func cloudflareDomains(config, domain string) ([]string, error) {
	if config != "" && domain != "" {
		return nil, errors.New("--config 与 --domain 只能选一个")
	}
	if domain != "" {
		return []string{domain}, nil
	}
	if config == "" {
		config = paths.Applied()
		if _, err := os.Lstat(config); errors.Is(err, os.ErrNotExist) {
			config = paths.State()
		}
	}
	s, err := model.Load(config)
	if err != nil {
		return nil, fmt.Errorf("请通过 --domain DOMAIN 或 --config FILE 指定证书域名：%w", err)
	}
	names := model.CertDomains(s)
	if len(names) == 0 {
		return nil, errors.New("配置没有需要证书的域名，请使用 --domain DOMAIN")
	}
	return names, nil
}

func cloudflareCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("用法：cf login|check|status [--config FILE | --domain DOMAIN] [login: --token-file FILE]，或 cf logout")
	}
	action := args[0]
	if action != "login" && action != "status" && action != "check" && action != "logout" {
		return errors.New("cf 操作仅支持 login、check、status、logout")
	}
	f := fs("cf " + action)
	var config, domain, file string
	if action != "logout" {
		f.StringVar(&config, "config", "", "certificate configuration")
		f.StringVar(&domain, "domain", "", "certificate domain")
	}
	if action == "login" || action == "check" {
		f.StringVar(&file, "token-file", "", "private API token file")
	}
	if err := parseOnlyFlags(f, args[1:]); err != nil {
		return err
	}
	if action == "check" {
		if file == "" {
			return errors.New("cf check 需要 --token-file FILE")
		}
		names, err := cloudflareDomains(config, domain)
		if err != nil {
			return err
		}
		if err = authorizeCloudflare(ctx, paths, names, file, true, cert.Options{}, nil, os.Stdout, func(string) error { return nil }); err != nil {
			return err
		}
		fmt.Println("只读检查完成，未保存凭据。")
		return nil
	}
	unlock, err := lockManager()
	if err != nil {
		return err
	}
	defer unlock()
	// Do not bypass a service transaction's pending credential rollback.
	journal := filepath.Join(paths.Data, "transaction")
	if _, err := os.Lstat(journal); !errors.Is(err, os.ErrNotExist) {
		return errors.New("存在待恢复事务或无法检查其状态，请先执行 vpskit recover")
	}
	if action == "logout" {
		if err := cert.ForgetCloudflareToken(paths); err != nil {
			return err
		}
		fmt.Println("已移除本机 Cloudflare Token；如需撤销授权，请在 Cloudflare 删除该 Token。自动续期前需重新登录。")
		return nil
	}
	names, err := cloudflareDomains(config, domain)
	if err != nil {
		return err
	}
	if action == "login" {
		if err := loginCloudflare(ctx, paths, names, file, true, cert.Options{}, promptCloudflareToken, os.Stdout); err != nil {
			return err
		}
		fmt.Println("Cloudflare 授权已私密保存，后续配置与续期自动复用。")
		return nil
	}
	token, err := cert.LoadCloudflareToken(paths)
	if err != nil {
		return fmt.Errorf("Cloudflare 尚未登录或授权文件不可用：%w", err)
	}
	zones, err := cert.CheckCloudflare(ctx, names, cert.Options{Token: token})
	if err != nil {
		return err
	}
	for _, zone := range zones {
		fmt.Printf("%s → Cloudflare Zone %s\n", zone.Domain, zone.Name)
	}
	fmt.Println("已保存授权，Zone 与 DNS 读取正常；写权限仍需实际签发验证。")
	return nil
}
