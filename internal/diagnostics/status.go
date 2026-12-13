package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"vpskit/internal/cert"
	"vpskit/internal/model"
	"vpskit/internal/platform"
	"vpskit/internal/updater"
)

type Listener struct {
	Protocol string `json:"protocol"`
	Purpose  string `json:"purpose"`
	Local    int    `json:"local_port"`
	Public   int    `json:"public_port"`
}
type Subscription struct {
	Host     string `json:"domain"`
	Port     int    `json:"port"`
	Listener string `json:"listener"`
	Hours    int    `json:"interval_hours"`
}
type Certificate struct {
	Mode      string     `json:"mode"`
	Status    string     `json:"status"`
	Expires   *time.Time `json:"expires"`
	Due       *bool      `json:"renewal_due"`
	Scheduled *bool      `json:"renewal_scheduled"`
}

// Snapshot is an explicit allowlist. State, nodes, credential contents and raw
// command errors must never be embedded in the report or error messages.
type Snapshot struct {
	Manager     updater.Build        `json:"manager"`
	Core        string               `json:"configured_core"`
	Init        string               `json:"init"`
	Services    map[string]bool      `json:"services"`
	Transaction bool                 `json:"transaction_pending"`
	Editable    string               `json:"editable_state"`
	Resources   Resources            `json:"resources"`
	Kernel      *platform.KernelInfo `json:"kernel"`
	TCP         *platform.Congestion `json:"tcp"`
	TLS         Certificate          `json:"certificate"`
	CF          string               `json:"cloudflare_file"`
	Sub         *Subscription        `json:"subscription"`
	Ports       []Listener           `json:"listeners"`
	Hop         string               `json:"hop,omitempty"`
	HopSeconds  int                  `json:"hop_seconds,omitempty"`
}

func Collect(ctx context.Context, m *platform.Manager) (Snapshot, error) {
	p := m.Paths
	r := Snapshot{Manager: updater.Current(), Init: m.Init, Editable: "unknown", Resources: System(p.Data), CF: cert.CredentialStatus(p), TLS: Certificate{Status: "unknown"}}
	pending := func() bool {
		_, err := os.Lstat(filepath.Join(p.Data, "transaction"))
		return !errors.Is(err, os.ErrNotExist)
	}
	r.Transaction = pending()
	// Keep slow or unavailable system tools from blocking other checks.
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	active, serviceErr := m.Status(bounded)
	if serviceErr == nil {
		r.Services = active
	}
	cancel()
	bounded, cancel = context.WithTimeout(ctx, 3*time.Second)
	if info, err := m.RunningKernel(bounded); err == nil {
		r.Kernel = &info
	}
	cancel()
	bounded, cancel = context.WithTimeout(ctx, 3*time.Second)
	if tcp, err := m.Congestion(bounded); err == nil {
		r.TCP = &tcp
	}
	cancel()
	s, err := model.Load(p.Applied())
	if err != nil || model.Validate(s) != nil {
		return r, errors.New("无法读取有效的已应用配置，请检查安装及事务状态")
	}
	r.Core = s.CoreVersion
	if edit, err := model.Load(p.State()); err == nil && model.Validate(edit) == nil {
		r.Editable = "applied"
		if !reflect.DeepEqual(edit, s) {
			r.Editable = "modified"
		}
	} else {
		r.Editable = "unreadable"
	}
	r.TLS = certificate(s, p)
	if r.TLS.Mode == "cloudflare" {
		bounded, cancel = context.WithTimeout(ctx, 3*time.Second)
		r.TLS.Scheduled = m.RenewalScheduled(bounded, active)
		cancel()
	}
	if h := s.Nodes["hy2"]; h != nil && h.Enabled && h.Hop != "" {
		r.Hop = h.Hop
		r.HopSeconds = h.HopSeconds
	}
	if s.Subscription != nil {
		domain, port := model.SubscriptionEndpoint(s)
		r.Sub = &Subscription{domain, port, model.SubscriptionListener(s), s.Subscription.RefreshHours()}
	}
	for _, l := range model.Listeners(s, false) {
		port := l.Number
		if n := s.Nodes[l.Purpose]; n != nil {
			port = model.ClientPort(n)
		} else if l.Purpose == "subscription" && r.Sub != nil {
			port = r.Sub.Port
		}
		r.Ports = append(r.Ports, Listener{l.Protocol, l.Purpose, l.Number, port})
	}
	r.Transaction = r.Transaction || pending()
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	if serviceErr != nil {
		return r, errors.New("无法查询服务状态，其他信息已保留")
	}
	return r, nil
}
func certificate(s *model.State, p model.Paths) Certificate {
	if !model.NeedsCert(s) {
		return Certificate{Status: "unused"}
	}
	c := Certificate{Mode: s.CertificateMode, Status: "invalid"}
	info, err := cert.InspectFiles(s, p.Cert(), p.Key(), s.CertificateMode == "cloudflare")
	if err == nil {
		c.Status = "valid"
		c.Expires = &info.Expires
		c.Due = &info.RenewalDue
		return c
	}
	if expires, err := cert.LeafExpiry(p.Cert()); err == nil {
		c.Expires = &expires
		if !expires.After(time.Now()) {
			c.Status = "expired"
			due := true
			c.Due = &due
		}
	} else if os.IsNotExist(err) {
		c.Status = "missing"
	}
	return c
}
func yn(b *bool) string {
	if b == nil {
		return "未知"
	}
	if *b {
		return "是"
	}
	return "否"
}
func (r Snapshot) WriteText(w io.Writer) {
	fmt.Fprintf(w, "GBOX %s    sing-box 配置版本 %s    %s\n", r.Manager, r.Core, r.Init)
	if r.Transaction {
		fmt.Fprintln(w, "存在待处理事务，以下信息可能反映中间状态。请执行 vpskit recover。")
	}
	if r.Editable == "modified" {
		fmt.Fprintln(w, "注意：state.json 存在尚未成功应用的修改。")
	}
	if r.Editable == "unreadable" {
		fmt.Fprintln(w, "state.json 不可读或配置无效。")
	}
	for _, name := range []string{"vpskit-core", "vpskit-web"} {
		if active, ok := r.Services[name]; ok {
			fmt.Fprintf(w, "%s: %t\n", name, active)
		} else {
			fmt.Fprintln(w, name, "未知")
		}
	}
	fmt.Fprintln(w, "\n系统资源")
	r.Resources.WriteText(w)
	if k := r.Kernel; k != nil {
		fmt.Fprintln(w, "内核 ", k.Release)
		if k.HostManaged {
			fmt.Fprintln(w, "内核可能由宿主管理。")
		}
		if k.RebootRequired {
			fmt.Fprintln(w, "系统已标记需要重启。")
		}
	} else {
		fmt.Fprintln(w, "内核  未知")
	}
	if tcp := r.TCP; tcp != nil {
		fmt.Fprintf(w, "TCP %s，默认队列 %s，BBR 可用 %s\n", tcp.Algorithm, tcp.Queue, yn(tcp.Available))
	} else {
		fmt.Fprintln(w, "TCP / BBR  未知")
	}
	fmt.Fprintln(w, "\n证书与授权")
	c := r.TLS
	fmt.Fprintln(w, "TLS", c.Mode, map[string]string{"valid": "校验通过", "unused": "无需证书", "missing": "缺少证书", "expired": "已过期", "invalid": "校验失败，请执行 cert status", "unknown": "未知"}[c.Status])
	if c.Expires != nil {
		fmt.Fprintln(w, "到期时间", c.Expires.Format(time.RFC3339), "进入续期窗口", yn(c.Due))
	}
	if c.Mode == "cloudflare" {
		fmt.Fprintln(w, "续期调度正常", yn(c.Scheduled))
	} else if c.Mode == "files" {
		fmt.Fprintln(w, "文件证书需手动更新。")
	}
	fmt.Fprintln(w, "Cloudflare", map[string]string{"missing": "未保存授权文件", "present": "已保存授权文件，权限未联网验证", "invalid": "请检查授权文件及权限"}[r.CF])
	fmt.Fprintln(w, "\n监听与订阅")
	if r.Hop != "" {
		fmt.Fprintf(w, "HY2 UDP %s，每 %d 秒跳跃\n", r.Hop, r.HopSeconds)
	}
	if s := r.Sub; s != nil {
		fmt.Fprintf(w, "订阅 HTTPS %s:%d，入口 %s，建议刷新间隔 %d 小时。查看链接请用 subscription show。\n", s.Host, s.Port, s.Listener, s.Hours)
	} else if r.Core != "" {
		fmt.Fprintln(w, "在线订阅已关闭。")
	}
	for _, p := range r.Ports {
		fmt.Fprintf(w, "%s 本机 %d 公网 %d %s\n", p.Protocol, p.Local, p.Public, p.Purpose)
	}
}
