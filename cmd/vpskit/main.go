package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"golang.org/x/term"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"vpskit/internal/app"
	"vpskit/internal/backup"
	"vpskit/internal/cert"
	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/store"
	"vpskit/internal/web"
)

var input = bufio.NewReader(os.Stdin)
var paths = model.PathsAt("")
var errManagerBusy = errors.New("另一个管理操作正在执行")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		os.Exit(1)
	}
}
func usage() {
	fmt.Printf(`VPSKit %s — Go 管理器 / 独立 sing-box
  vpskit init --out node.json [--server IP --domain DOMAIN --ws-domain DOMAIN]
  vpskit validate --config node.json
  vpskit render --config node.json --out ./review
  vpskit install --config node.json [--token-file FILE] [--core-file FILE]
  vpskit configure                   交互修改配置 / 首次配置
  vpskit cf login [--config FILE | --domain DOMAIN] [--token-file FILE]
  vpskit cf status [--config FILE | --domain DOMAIN] | cf logout
  vpskit apply [--config FILE]        校验、应用，失败恢复
  vpskit node KIND --enabled=false   停用单节点，保留凭据
  vpskit node KIND --port PORT [--external-port PUBLIC_PORT] [--name NAME --fingerprint chrome] [--dry-run]
  vpskit node hy2 --hop 20000-20100 [--hop-seconds 30] [--dry-run]
  vpskit node KIND ... --config FILE --out NEWFILE  离线生成候选
  vpskit subscription show|enable|rotate|disable [--domain DOMAIN --port PORT --external-port PORT]
  vpskit status|doctor|logs|export
  vpskit renew                       检查签证与续期
  vpskit backup FILE [--password-file FILE] [--include-token]
  vpskit restore FILE --server IP [--password-file FILE] [--token-file FILE]
  vpskit upgrade 1.x.y                显式升级 sing-box
  vpskit rotate reality|anytls|ws|hy2|all
  vpskit bbr on|off|status
  vpskit recover                     恢复中断的配置事务
  vpskit uninstall --yes [--purge]    默认保留配置；purge 删除凭据和网站
  vpskit version
`, model.Version)
}

// parse accepts flags before or after positional arguments.
func parse(f *flag.FlagSet, args []string) ([]string, error) {
	var opts, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		name := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
		spec := f.Lookup(name)
		if spec == nil {
			return nil, fmt.Errorf("unknown flag --%s", name)
		}
		opts = append(opts, a)
		if strings.Contains(a, "=") {
			continue
		}
		b, ok := spec.Value.(interface{ IsBoolFlag() bool })
		if !ok || !b.IsBoolFlag() {
			if i+1 == len(args) {
				return nil, fmt.Errorf("--%s requires a value", name)
			}
			i++
			opts = append(opts, args[i])
		}
	}
	return pos, f.Parse(opts)
}
func fs(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}
func parseOnlyFlags(f *flag.FlagSet, args []string) error {
	pos, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("%s does not accept positional arguments", f.Name())
	}
	return nil
}
func requireRoot() error {
	if runtime.GOOS != "linux" {
		return errors.New("系统管理命令只能在 Linux VPS 运行；init/validate/render 可离线运行")
	}
	if os.Geteuid() != 0 {
		return errors.New("请在目标 VPS 使用 root")
	}
	if _, e := os.Stat("/etc/debian_version"); e != nil {
		if _, e = os.Stat("/etc/alpine-release"); e != nil {
			return errors.New("仅支持 Debian / Ubuntu / Alpine")
		}
	}
	return nil
}
func secretFile(path string) (string, error) {
	fi, e := os.Stat(path)
	if e != nil {
		return "", e
	}
	if !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return "", errors.New("凭据文件必须为小于 4 KiB 的普通文件")
	}
	if runtime.GOOS == "linux" && fi.Mode().Perm()&0077 != 0 {
		return "", errors.New("凭据文件权限需为 600 或更严格")
	}
	b, e := os.ReadFile(path)
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), e
}
func password(file string, confirm bool) (string, error) {
	if file != "" {
		return secretFile(file)
	}
	tty, e := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if e != nil {
		return "", errors.New("无终端，请使用 --password-file")
	}
	defer tty.Close()
	fmt.Fprint(tty, "备份密码（至少12字符，不回显）: ")
	a, e := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if e != nil {
		return "", e
	}
	if confirm {
		fmt.Fprint(tty, "再输入一次: ")
		b, e := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		if e != nil {
			return "", e
		}
		if string(a) != string(b) {
			return "", errors.New("两次密码不一致")
		}
	}
	return string(a), nil
}
func manager() (*platform.Manager, *app.Engine, error) {
	m := platform.New(paths)
	if m.Init == "" {
		return nil, nil, errors.New("需要运行中的 systemd 或 OpenRC")
	}
	files, e := platform.ServiceFiles(paths, m.Init)
	if e != nil {
		return nil, nil, e
	}
	var extra []string
	for name := range files {
		extra = append(extra, name)
	}
	egn := &app.Engine{Paths: paths, Services: m, ExtraRoots: extra, Reload: m.Reload, Enabled: m.Enabled, RestoreEnabled: m.RestoreEnabled, RestoreActive: m.RestoreActive}
	return m, egn, nil
}
func committed() (*model.State, error) {
	s, e := model.Load(paths.Applied())
	if e != nil {
		return nil, fmt.Errorf("缺少成功应用的状态，请先 install：%w", e)
	}
	return s, model.Validate(s)
}
func saveExports(s *model.State, dest string) error {
	files, e := client.Render(s)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(dest, 0700); e != nil {
		return e
	}
	if e = os.Chmod(dest, 0700); e != nil {
		return e
	}
	for name, b := range files {
		if e = store.Atomic(filepath.Join(dest, name), b, 0600); e != nil {
			return e
		}
	}
	fmt.Println("客户端文件：", dest)
	printSubscriptions(s)
	return nil
}
func readSource(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("输入文件类型或大小不符合要求")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("输入文件过大")
	}
	return b, e
}

func run(ctx context.Context, args []string) (err error) {
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(cancelInput); ok {
				err = errors.New("输入已取消")
			} else {
				panic(v)
			}
		}
	}()
	if len(args) == 0 {
		return menu(ctx)
	}
	cmd := args[0]
	args = args[1:]
	var nodeChange *nodeOptions
	switch cmd {
	case "subscription":
		return subscriptionCommand(ctx, args)
	case "node":
		var e error
		nodeChange, e = parseNode(args)
		if e != nil {
			return e
		}
		if nodeChange.source != "" || nodeChange.dryRun {
			return offlineNode(nodeChange)
		}
	case "help", "--help", "-h":
		usage()
		return nil
	case "version", "--version":
		if len(args) != 0 {
			return errors.New("version takes no arguments")
		}
		fmt.Printf("vpskit %s (%s/%s), tested sing-box %s\n", model.Version, runtime.GOOS, runtime.GOARCH, model.CoreVersion)
		return nil
	case "init":
		return initConfig(args)
	case "validate":
		f := fs(cmd)
		source := f.String("config", "", "")
		e := parseOnlyFlags(f, args)
		if e != nil {
			return e
		}
		s, e := model.Load(*source)
		if e != nil {
			return e
		}
		if e = model.Validate(s); e != nil {
			return e
		}
		fmt.Println("配置字段与组合检查通过；未证明公网连通")
		return nil
	case "render":
		return render(args)
	}
	switch cmd {
	case "configure", "status", "doctor", "logs", "renew", "recover", "recover-boot", "hop-clear", "serve":
		if len(args) != 0 {
			return fmt.Errorf("%s takes no arguments", cmd)
		}
	}
	if e := requireRoot(); e != nil {
		return e
	}
	if cmd == "cf" {
		return cloudflareCommand(ctx, args)
	}
	// Init guards run while Apply may hold the manager lock. This query
	// reads only the atomic running snapshot, after the recovery dependency.
	if cmd == "service-needed" {
		if len(args) != 1 {
			return errors.New("service-needed requires exactly one service name")
		}
		needed, e := app.ServiceNeeded(paths, args[0])
		if e != nil {
			return e
		}
		fmt.Println(needed)
		return nil
	}
	bootHop := false
	if cmd == "hop-apply" {
		var e error
		bootHop, e = parseHopBoot(args)
		if e != nil {
			return e
		}
	}
	if cmd == "serve" {
		s, e := model.Load(filepath.Join(paths.Etc, "running-state.json"))
		if e != nil {
			return e
		}
		if e = model.Validate(s); e != nil {
			return e
		}
		return web.Serve(ctx, s, paths)
	}
	m, engine, e := manager()
	if e != nil {
		return e
	}
	unlock, e := lockManager()
	if e != nil {
		if (cmd == "recover-boot" || bootHop) && errors.Is(e, errManagerBusy) {
			pid, _ := lockOwnerPID()
			if engine.ActivationOwnedBy(pid) {
				// Apply/rollback applies Hop directly before starting services.
				// A dependency must not recurse into that owner's lock.
				return nil
			}
		}
		return e
	}
	defer unlock()
	if cmd == "recover-boot" {
		return engine.RecoverBoot(ctx)
	}
	if cmd == "hop-apply" {
		s, e := committed()
		if e != nil {
			return e
		}
		return m.Hop(ctx, s)
	}
	if cmd == "recover" {
		return engine.Recover(ctx)
	}
	if e = engine.Recover(ctx); e != nil {
		return e
	}
	switch cmd {
	case "node":
		base, er := nodeBase()
		if er != nil {
			return er
		}
		candidate, er := nodeChange.candidate(base)
		if er != nil {
			return er
		}
		if er = previewNode(os.Stdout, base, candidate, nodeChange.kind); er != nil {
			return er
		}
		if reflect.DeepEqual(base, candidate) && nodeChange.token == "" && nodeChange.chain == "" && nodeChange.key == "" {
			fmt.Println("配置未改变，无需重启。")
			return nil
		}
		return activate(ctx, m, engine, candidate, false, nodeChange.token, "", nodeChange.chain, nodeChange.key, app.Options{})
	case "install", "apply":
		f := fs(cmd)
		source := f.String("config", paths.State(), "")
		token := f.String("token-file", "", "")
		binary := f.String("core-file", "", "")
		chain := f.String("chain-file", "", "")
		key := f.String("key-file", "", "")
		e := parseOnlyFlags(f, args)
		if e != nil {
			return e
		}
		s, e := model.Load(*source)
		if e != nil {
			return e
		}
		return activate(ctx, m, engine, s, cmd == "install", *token, *binary, *chain, *key, app.Options{})
	case "configure":
		s, e := model.Load(paths.Applied())
		fresh := errors.Is(e, os.ErrNotExist)
		if fresh {
			s, e = model.New()
		}
		if e != nil {
			return e
		}
		s, e = wizard(s)
		if e != nil {
			return e
		}
		var token, chain, key string
		if model.NeedsCert(s) && s.CertificateMode == "cloudflare" {
			if er := loginCloudflare(ctx, paths, model.CertDomains(s), "", false, cert.Options{}, promptCloudflareToken, os.Stdout); er != nil {
				return er
			}
		}
		if model.NeedsCert(s) && s.CertificateMode == "files" {
			chain = ask("现有完整证书链文件", paths.Cert())
			key = ask("现有证书私钥文件", paths.Key())
		}
		// A normal uninstall retains applied state but removes the core. The
		// same configure entry must support reinstalling that saved deployment.
		installCore, er := configureNeedsCore(paths, fresh)
		if er != nil {
			return er
		}
		return activate(ctx, m, engine, s, installCore, token, "", chain, key, app.Options{})
	case "hop-apply":
		s, e := committed()
		if e != nil {
			return e
		}
		return m.Hop(ctx, s)
	case "hop-clear":
		return m.ClearHop(ctx)
	case "status":
		return showStatus(ctx, m)
	case "logs":
		v, e := m.Logs(ctx)
		fmt.Print(v)
		return e
	case "doctor":
		s, e := committed()
		if e != nil {
			return e
		}
		if e = m.Healthy(ctx, s); e != nil {
			return e
		}
		if model.NeedsCert(s) {
			if e = cert.Validate(s, paths); e != nil {
				return e
			}
			exp, e := cert.Expiry(paths)
			if e != nil {
				return e
			}
			fmt.Println("证书到期：", exp.UTC().Format(time.RFC3339))
		}
		if e = probeTargets(ctx, s); e != nil {
			return e
		}
		if e = core.Check(ctx, paths.Core(), paths.Config()); e != nil {
			return e
		}
		fmt.Println("本机检查通过；仍需从外部设备验收 TCP、UDP、CDN 和跳跃")
		return nil
	case "export":
		f := fs(cmd)
		dest := f.String("out", paths.Exports(), "")
		e := parseOnlyFlags(f, args)
		if e != nil {
			return e
		}
		s, e := committed()
		if e != nil {
			return e
		}
		return saveExports(s, *dest)
	case "renew":
		s, e := committed()
		if e != nil {
			return e
		}
		if !model.NeedsCert(s) || s.CertificateMode != "cloudflare" {
			fmt.Println("无需自动续期")
			return nil
		}
		if exp, er := cert.Expiry(paths); er == nil && time.Until(exp) > 30*24*time.Hour && cert.Validate(s, paths) == nil {
			fmt.Println("证书尚不需要续期")
			return nil
		}
		return activate(ctx, m, engine, s, false, "", "", "", "", app.Options{PreserveEditable: true})
	case "backup":
		f := fs(cmd)
		pf := f.String("password-file", "", "")
		token := f.Bool("include-token", false, "")
		pos, e := parse(f, args)
		if e != nil {
			return e
		}
		if len(pos) != 1 {
			return errors.New("backup 需要目标文件")
		}
		pw, e := password(*pf, true)
		if e != nil {
			return e
		}
		return backup.Create(ctx, paths, pos[0], pw, *token)
	case "restore":
		f := fs(cmd)
		pf := f.String("password-file", "", "")
		address := f.String("server", "", "")
		token := f.String("token-file", "", "")
		pos, e := parse(f, args)
		if e != nil {
			return e
		}
		if len(pos) != 1 || *address == "" {
			return errors.New("restore FILE --server ADDRESS 为必填")
		}
		if _, er := os.Stat(paths.State()); !errors.Is(er, os.ErrNotExist) {
			return errors.New("restore 只允许未初始化的新 VPS")
		}
		pw, e := password(*pf, false)
		if e != nil {
			return e
		}
		files, e := backup.Read(ctx, pos[0], pw)
		if e != nil {
			return e
		}
		var s model.State
		if e = json.Unmarshal(files["state.json"], &s); e != nil {
			return e
		}
		s.Server = *address
		delete(files, "state.json")
		delete(files, "applied-state.json")
		assets := func(context.Context) error { return backup.RestoreAssets(paths, files) }
		return activate(ctx, m, engine, &s, true, *token, "", "", "", app.Options{Prepare: assets})
	case "upgrade":
		if len(args) != 1 {
			return errors.New("upgrade 需要指定版本 1.x.y")
		}
		s, e := committed()
		if e != nil {
			return e
		}
		s.CoreVersion = args[0]
		if e = model.Validate(s); e != nil {
			return e
		}
		return activate(ctx, m, engine, s, false, "", "", "", "", app.Options{Prepare: func(c context.Context) error { return replaceCore(c, s.CoreVersion, "") }})
	case "rotate":
		if len(args) != 1 {
			return errors.New("rotate 需要 reality|anytls|ws|hy2|all")
		}
		s, e := committed()
		if e != nil {
			return e
		}
		fresh, e := model.New()
		if e != nil {
			return e
		}
		found := args[0] == "all"
		for _, k := range model.Kinds {
			if k == args[0] || args[0] == "all" {
				found = true
				n, f := s.Nodes[k], fresh.Nodes[k]
				n.UUID = f.UUID
				n.Password = f.Password
				n.PrivateKey = f.PrivateKey
				n.PublicKey = f.PublicKey
				n.ShortID = f.ShortID
				n.ObfsPassword = f.ObfsPassword
			}
		}
		if !found {
			return errors.New("无效协议")
		}
		return activate(ctx, m, engine, s, false, "", "", "", "", app.Options{})
	case "bbr":
		if len(args) != 1 {
			return errors.New("bbr 需要 on|off|status")
		}
		return m.BBR(ctx, args[0])
	case "uninstall":
		f := fs(cmd)
		yes := f.Bool("yes", false, "")
		purge := f.Bool("purge", false, "")
		e := parseOnlyFlags(f, args)
		if e != nil {
			return e
		}
		if !*yes {
			return errors.New("卸载需要显式 --yes；--purge 还将删除配置、凭据和网站")
		}
		if e = m.Uninstall(ctx); e != nil {
			return e
		}
		for _, p := range []string{paths.Core(), paths.Self} {
			if er := os.Remove(p); er != nil && !errors.Is(er, os.ErrNotExist) {
				return er
			}
		}
		if *purge {
			for _, p := range []string{paths.Etc, paths.Data, paths.Lib} {
				if e = safePurge(p); e != nil {
					return e
				}
			}
		} else {
			fmt.Println("配置、证书、导出和网站已保留。")
		}
		return nil
	default:
		usage()
		return fmt.Errorf("未知命令 %s", cmd)
	}
}

func parseHopBoot(args []string) (bool, error) {
	f := fs("hop-apply")
	boot := f.Bool("boot", false, "init dependency; only skip a verified live activation owner")
	pos, err := parse(f, args)
	if err != nil {
		return false, err
	}
	if len(pos) != 0 {
		return false, errors.New("hop-apply takes no positional arguments")
	}
	return *boot, nil
}
func replaceCore(ctx context.Context, version, source string) error {
	candidate := paths.Core() + ".candidate"
	if e := os.Remove(candidate); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	defer os.Remove(candidate)
	if source != "" {
		b, e := readSource(source, 256<<20)
		if e != nil {
			return e
		}
		if e = store.Atomic(candidate, b, 0755); e != nil {
			return e
		}
	} else {
		if e := core.Download(ctx, version, candidate); e != nil {
			return e
		}
	}
	if e := verifyCoreVersion(ctx, candidate, version); e != nil {
		return e
	}
	return os.Rename(candidate, paths.Core())
}
func verifyCoreVersion(ctx context.Context, binary, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, e := platformExec(ctx, binary, "version")
	if e != nil {
		return fmt.Errorf("候选核心无法运行：%w", e)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "sing-box" && f[1] == "version" && f[2] == version {
			return nil
		}
	}
	return errors.New("已安装核心版本与配置不一致；请用 upgrade 显式升级")
}
func activate(ctx context.Context, m *platform.Manager, engine *app.Engine, s *model.State, install bool, tokenFile, coreFile, chainFile, keyFile string, options app.Options) error {
	if e := model.Validate(s); e != nil {
		return e
	}
	if e := m.Preflight(ctx, s); e != nil {
		return e
	}
	if e := probeTargets(ctx, s); e != nil {
		return e
	}
	if model.NeedsCert(s) {
		pool, e := x509.SystemCertPool()
		if e != nil || pool == nil || len(pool.Subjects()) == 0 {
			return errors.New("请先安装目标系统 ca-certificates")
		}
	}
	var token string
	var chain, key []byte
	var e error
	if tokenFile != "" {
		if !model.NeedsCert(s) || s.CertificateMode != "cloudflare" {
			return errors.New("--token-file 仅用于需要证书的 cloudflare 模式")
		}
		token, e = cert.CloudflareTokenFile(tokenFile)
		if e != nil {
			return e
		}
		if _, e = cert.CheckCloudflare(ctx, model.CertDomains(s), cert.Options{Token: token}); e != nil {
			return e
		}
	}
	if chainFile != "" || keyFile != "" {
		chain, e = readSource(chainFile, 2<<20)
		if e != nil {
			return e
		}
		key, e = readSource(keyFile, 1<<20)
		if e != nil {
			return e
		}
	}
	assets := options.Prepare
	prepare := func(c context.Context) error {
		if assets != nil {
			if er := assets(c); er != nil {
				return er
			}
		}
		if token != "" {
			if er := store.Atomic(filepath.Join(paths.Etc, "cloudflare-token"), []byte(token), 0600); er != nil {
				return er
			}
		}
		if len(chain) > 0 {
			if er := store.Atomic(paths.Key(), key, 0600); er != nil {
				return er
			}
			if er := store.Atomic(paths.Cert(), chain, 0600); er != nil {
				return er
			}
		}
		if install || coreFile != "" {
			if er := replaceCore(c, s.CoreVersion, coreFile); er != nil {
				return er
			}
		}
		if er := verifyCoreVersion(c, paths.Core(), s.CoreVersion); er != nil {
			return er
		}
		// A release's default configure path is also a manager update on an
		// existing installation. Refresh executable and unit definitions inside
		// the same rollback boundary without implicitly upgrading the core.
		exe, er := os.Executable()
		if er != nil {
			return er
		}
		if er = refreshManager(c, m, exe); er != nil {
			return er
		}
		return cert.Ensure(c, s, paths, cert.Options{Token: token})
	}
	options.Prepare = prepare
	if e = engine.Apply(ctx, s, options); e != nil {
		return e
	}
	fmt.Println("已应用配置，客户端文件：", paths.Exports())
	if !options.PreserveEditable {
		printSubscriptions(s)
	}
	for _, p := range model.Ports(s, false) {
		fmt.Printf("本机需放行 %s %d (%s)\n", p.Protocol, p.Number, p.Purpose)
	}
	for _, p := range model.PublicPorts(s) {
		fmt.Printf("公网需放行/映射 %s %d (%s)\n", p.Protocol, p.Number, p.Purpose)
	}
	fmt.Println("公网映射须在服务商侧配置；本机检查不能确认映射可达。")
	return nil
}
func refreshManager(ctx context.Context, m *platform.Manager, source string) error {
	if err := installManager(source, m.Paths.Self); err != nil {
		return err
	}
	return m.Install(ctx)
}
func configureNeedsCore(p model.Paths, fresh bool) (bool, error) {
	_, err := os.Stat(p.Core())
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return fresh, nil
}
func installManager(source, destination string) error {
	src, err := os.Stat(source)
	if err != nil {
		return err
	}
	if dst, err := os.Stat(destination); err == nil && os.SameFile(src, dst) {
		return nil
	}
	b, err := readSource(source, 128<<20)
	if err != nil {
		return err
	}
	return store.Atomic(destination, b, 0755)
}
func probeTargets(ctx context.Context, s *model.State) error {
	for _, kind := range []string{"reality", "anytls"} {
		if n := s.Nodes[kind]; n != nil && n.Enabled {
			t := model.EffectiveTarget(s, kind)
			if t.Mode == "external" {
				if e := core.Probe(ctx, t); e != nil {
					return fmt.Errorf("%s 外部 REALITY 目标：%w", kind, e)
				}
			}
		}
	}
	return nil
}
func showStatus(ctx context.Context, m *platform.Manager) error {
	v, e := m.Status(ctx)
	if e != nil {
		return e
	}
	for _, name := range []string{"vpskit-core", "vpskit-web"} {
		fmt.Printf("%s: %t\n", name, v[name])
	}
	s, e := committed()
	if e != nil {
		return e
	}
	fmt.Println("核心版本：", s.CoreVersion)
	a, _ := os.ReadFile(paths.State())
	b, _ := os.ReadFile(paths.Applied())
	if string(a) != string(b) {
		fmt.Println("注意：state.json 存在尚未成功应用的修改。")
	}
	for _, p := range model.Ports(s, false) {
		n := s.Nodes[p.Purpose]
		port := p.Number
		if n != nil {
			port = model.ClientPort(n)
		}
		fmt.Printf("%s 本机 %d 公网 %d %s\n", p.Protocol, p.Number, port, p.Purpose)
	}
	return nil
}
func safePurge(path string) error {
	allowed := model.PathsAt("")
	if path != allowed.Etc && path != allowed.Data && path != allowed.Lib {
		return errors.New("拒绝删除非本工具目录")
	}
	fi, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("拒绝删除符号链接目录")
	}
	return os.RemoveAll(path)
}

func initConfig(args []string) error {
	f := fs("init")
	out := f.String("out", "node.json", "")
	server := f.String("server", "", "")
	domain := f.String("domain", "", "")
	ws := f.String("ws-domain", "", "")
	only := f.String("only", "reality,anytls,ws,hy2", "")
	external := f.String("external-sni", "", "")
	fp := f.String("fingerprint", "chrome", "")
	hop := f.String("hop", "", "")
	ipv6 := f.Bool("ipv6", false, "")
	email := f.String("email", "", "ACME email")
	certificateMode := f.String("certificate-mode", "cloudflare", "cloudflare or files")
	e := parseOnlyFlags(f, args)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(*out); !errors.Is(e, os.ErrNotExist) {
		return errors.New("输出文件已存在或不可访问，拒绝覆盖")
	}
	s, e := model.New()
	if e != nil {
		return e
	}
	s.Server = *server
	s.Domain = *domain
	s.Fingerprint = *fp
	s.IPv6 = *ipv6
	s.Email = *email
	s.CertificateMode = *certificateMode
	s.Nodes["ws"].Host = *ws
	if *ws == "" {
		s.Nodes["ws"].Host = *domain
	}
	s.Nodes["hy2"].Hop = *hop
	enabled := map[string]bool{}
	for _, k := range strings.Split(*only, ",") {
		if s.Nodes[k] == nil {
			return fmt.Errorf("未知协议 %s", k)
		}
		enabled[k] = true
	}
	for k, n := range s.Nodes {
		n.Enabled = enabled[k]
	}
	if *external != "" {
		s.RealityMode = "external"
		s.External = model.External{Server: *external, Port: 443, SNI: *external}
	}
	if s.Server != "" {
		if e = model.Validate(s); e != nil {
			return e
		}
	}
	b, e := model.Encode(s)
	if e != nil {
		return e
	}
	if e = store.Atomic(*out, b, 0600); e != nil {
		return e
	}
	fmt.Println("已生成含随机凭据的配置：", *out)
	if s.Server == "" {
		fmt.Println("请填写 server、域名和需要的协议后执行 validate。")
	}
	return nil
}
func render(args []string) error {
	f := fs("render")
	source := f.String("config", "", "")
	dest := f.String("out", "", "")
	root := f.String("root", "", "离线证书路径前缀")
	e := parseOnlyFlags(f, args)
	if e != nil {
		return e
	}
	if *dest == "" {
		return errors.New("需要 --out")
	}
	s, e := model.Load(*source)
	if e != nil {
		return e
	}
	if e = model.Validate(s); e != nil {
		return e
	}
	if entries, er := os.ReadDir(*dest); er == nil && len(entries) > 0 {
		return errors.New("render 输出目录必须为空")
	}
	if e = os.MkdirAll(*dest, 0700); e != nil {
		return e
	}
	b, e := core.Render(s, model.PathsAt(*root))
	if e != nil {
		return e
	}
	if e = store.Atomic(filepath.Join(*dest, "server.json"), b, 0600); e != nil {
		return e
	}
	rules, e := platform.HopRules(s)
	if e != nil {
		return e
	}
	if e = store.Atomic(filepath.Join(*dest, "hop.nft"), []byte(rules), 0600); e != nil {
		return e
	}
	return saveExports(s, *dest)
}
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
			n.Fingerprint = ask(kind+" 客户端指纹", model.EffectiveFingerprint(s, n))
		}
		if kind == "reality" || kind == "anytls" {
			t := model.EffectiveTarget(s, kind)
			own := yes(kind+" REALITY 使用自己的站点", t.Mode == "self")
			if own {
				n.Target = &model.Target{Mode: "self"}
			} else {
				n.Target = &model.Target{Mode: "external", Server: ask("目标连接域名/IP", t.Server), SNI: ask("目标 SNI", t.SNI)}
				port := 443
				if t.Mode == "external" && t.Port != 0 {
					port = t.Port
				}
				n.Target.Port, err = strconv.Atoi(ask("目标端口", strconv.Itoa(port)))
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
		w.Path = ask("WS 路径", w.Path)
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
	if yes("启用 HTTPS 在线订阅", s.Subscription != nil || old.Subscription == nil) {
		if err := subscriptionWizard(s); err != nil {
			return nil, err
		}
	} else {
		s.Subscription = nil
	}
	s.CertificateMode = ask("证书模式 cloudflare/files", s.CertificateMode)
	s.Email = ask("ACME 邮箱", s.Email)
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
		fmt.Println("VPSKit：1 安装/修改  2 状态  3 导出  4 诊断  5 日志  6 续期  7 BBR\n8 加密备份  9 新机恢复  10 核心升级  11 轮换凭据  12 卸载  13 中断恢复  14 单节点修改  15 CF 授权  16 在线订阅  0 退出")
		v := ask("选择", "0")
		cmd := map[string]string{"1": "configure", "2": "status", "3": "export", "4": "doctor", "5": "logs", "6": "renew", "7": "bbr", "8": "backup", "9": "restore", "10": "upgrade", "11": "rotate", "12": "uninstall", "13": "recover", "14": "node", "15": "cf", "16": "subscription"}[v]
		if v == "0" {
			return nil
		}
		if cmd == "" {
			continue
		}
		args := []string{cmd}
		switch cmd {
		case "subscription":
			action := ask("订阅 show/enable/rotate/disable", "show")
			args = append(args, action)
			if action == "enable" {
				if domain := ask("订阅域名（留空共用现有域名）", ""); domain != "" {
					args = append(args, "--domain", domain)
				}
				args = append(args, "--port", ask("订阅本机端口（0 共用 REALITY/WS）", "0"))
				args = append(args, "--external-port", ask("公网映射端口（0 跟随）", "0"))
			}
		case "cf":
			action := ask("Cloudflare login/status/logout", "login")
			args = append(args, action)
			if action != "logout" {
				if domain := ask("证书域名（留空使用已保存配置）", ""); domain != "" {
					args = append(args, "--domain", domain)
				}
			}
		case "node":
			kind := ask("协议 reality/anytls/ws/hy2", "reality")
			action := ask("1 启用  2 停用  3 端口  4 名称  5 指纹  6 HY2 跳跃  7 公网映射端口", "1")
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
				args = append(args, "--hop", ask("UDP 范围 START-END（留空关闭跳跃）", ""))
			default:
				continue
			}
			if e := run(ctx, append(append([]string{}, args...), "--dry-run")); e != nil {
				fmt.Fprintln(os.Stderr, e)
				continue
			}
			if !yes("应用以上修改并重启相关服务", false) {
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
			args = append(args, ask("轮换 reality/anytls/ws/hy2/all", "all"))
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
