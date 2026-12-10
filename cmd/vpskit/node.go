package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"vpskit/internal/model"
)

type nodeOptions struct {
	kind, source, out, token, chain, key string
	dryRun                               bool
	enabled                              bool
	port, externalPort, hopSeconds       int
	name, fingerprint, hop               string
	set                                  map[string]bool
}

// Parse before taking the system lock or recovering a transaction: typos must
// never cause a service operation. Offline mode is explicitly opt-in.
func parseNode(args []string) (*nodeOptions, error) {
	o := &nodeOptions{set: map[string]bool{}}
	f := fs("node")
	f.StringVar(&o.source, "config", "", "offline source")
	f.StringVar(&o.out, "out", "", "new offline candidate file")
	f.BoolVar(&o.dryRun, "dry-run", false, "preview without writing or probing")
	f.BoolVar(&o.enabled, "enabled", false, "enable or disable, preserving credentials")
	f.IntVar(&o.port, "port", 0, "local listen port")
	f.IntVar(&o.externalPort, "external-port", 0, "public ingress port; 0 follows the listen port")
	f.StringVar(&o.name, "name", "", "client display name")
	f.StringVar(&o.fingerprint, "fingerprint", "", "client fingerprint; empty inherits global")
	f.StringVar(&o.hop, "hop", "", "HY2 UDP range; empty disables hopping")
	f.IntVar(&o.hopSeconds, "hop-seconds", 0, "HY2 hopping interval")
	f.StringVar(&o.token, "token-file", "", "Cloudflare token")
	f.StringVar(&o.chain, "chain-file", "", "certificate chain")
	f.StringVar(&o.key, "key-file", "", "certificate key")
	pos, err := parse(f, args)
	if err != nil {
		return nil, err
	}
	if len(pos) != 1 || !slices.Contains(model.Kinds, pos[0]) {
		return nil, errors.New("node requires exactly one of reality/anytls/ws/hy2")
	}
	o.kind = pos[0]
	f.Visit(func(v *flag.Flag) { o.set[v.Name] = true })
	changed := false
	for _, name := range []string{"enabled", "port", "external-port", "name", "fingerprint", "hop", "hop-seconds"} {
		changed = changed || o.set[name]
	}
	if !changed {
		return nil, errors.New("node requires at least one setting: --enabled, --port, --external-port, --name, --fingerprint, --hop, --hop-seconds")
	}
	if o.kind != "hy2" && (o.set["hop"] || o.set["hop-seconds"]) {
		return nil, errors.New("--hop and --hop-seconds require hy2")
	}
	if o.kind == "hy2" && o.set["fingerprint"] {
		return nil, errors.New("HY2 does not use a uTLS fingerprint")
	}
	if o.set["config"] && o.source == "" || o.set["out"] && o.out == "" {
		return nil, errors.New("--config and --out cannot be empty")
	}
	if o.out != "" && (o.source == "" || o.dryRun) {
		return nil, errors.New("--out requires --config and cannot be combined with --dry-run")
	}
	if o.source != "" && o.out == "" && !o.dryRun {
		return nil, errors.New("offline --config requires --out or --dry-run; use apply to activate the candidate")
	}
	if (o.chain == "") != (o.key == "") {
		return nil, errors.New("--chain-file and --key-file must be supplied together")
	}
	if (o.source != "" || o.dryRun) && (o.set["token-file"] || o.set["chain-file"] || o.set["key-file"]) {
		return nil, errors.New("certificate inputs are only accepted when applying a node change")
	}
	return o, nil
}

func (o *nodeOptions) candidate(base *model.State) (*model.State, error) {
	s := model.Clone(base)
	if s == nil || s.Nodes[o.kind] == nil {
		return nil, errors.New("node is absent from state")
	}
	n := s.Nodes[o.kind]
	if o.set["enabled"] {
		n.Enabled = o.enabled
	}
	if !n.Enabled && (o.set["port"] || o.set["external-port"] || o.set["name"] || o.set["fingerprint"] || o.set["hop"] || o.set["hop-seconds"]) {
		return nil, errors.New("change settings while the node is enabled; include --enabled=true to re-enable it")
	}
	if o.set["port"] {
		n.Port = o.port
	}
	if o.set["external-port"] {
		n.ExternalPort = o.externalPort
	}
	if o.set["name"] {
		n.Name = o.name
	}
	if o.set["fingerprint"] {
		n.Fingerprint = o.fingerprint
	}
	if o.set["hop"] {
		n.Hop = o.hop
	}
	if o.set["hop-seconds"] {
		n.HopSeconds = o.hopSeconds
	}
	if err := model.Validate(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Do not silently discard another pending edit to state.json.
func nodeBase() (*model.State, error) {
	s, err := committed()
	if err != nil {
		return nil, err
	}
	editable, err := model.Load(paths.State())
	if err != nil {
		return nil, err
	}
	if err = model.Validate(editable); err != nil {
		return nil, fmt.Errorf("editable state is invalid; resolve it before node changes: %w", err)
	}
	if !reflect.DeepEqual(s, editable) {
		return nil, errors.New("state.json has unapplied changes; apply them first or use node --config FILE --out NEWFILE")
	}
	return s, nil
}

func previewNode(w io.Writer, base, candidate *model.State, kind string) error {
	// Explicit allowlist: never serialize the credential-bearing State or Node.
	view := func(s *model.State) map[string]any {
		n := s.Nodes[kind]
		v := map[string]any{"enabled": n.Enabled, "name": n.Name, "port": n.Port,
			"external_port": n.ExternalPort, "client_port": model.ClientPort(n),
			"needs_certificate": model.NeedsCert(s), "needs_web": model.NeedsWeb(s)}
		if kind == "hy2" {
			v["hop"], v["hop_seconds"] = n.Hop, n.HopSeconds
		} else {
			v["fingerprint"] = model.EffectiveFingerprint(s, n)
		}
		return v
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{"node": kind, "before": view(base), "after": view(candidate)})
}

func offlineNode(o *nodeOptions) error {
	var s *model.State
	var err error
	if o.source != "" {
		s, err = model.Load(o.source)
	} else {
		if _, e := os.Lstat(filepath.Join(paths.Data, "transaction")); !errors.Is(e, os.ErrNotExist) {
			return errors.New("pending transaction or unreadable journal; run recover before previewing installed state")
		}
		s, err = nodeBase()
	}
	if err != nil {
		return err
	}
	if err = model.Validate(s); err != nil {
		return err
	}
	candidate, err := o.candidate(s)
	if err != nil {
		return err
	}
	if err = previewNode(os.Stdout, s, candidate, o.kind); err != nil {
		return err
	}
	if o.dryRun {
		fmt.Println("仅预览：未写文件、未探测端口/目标、未申请证书、未重启服务。")
		return nil
	}
	body, err := model.Encode(candidate)
	if err != nil {
		return err
	}
	// Exclusive creation also rejects an existing path or symlink. Never rewrite
	// the input or an earlier candidate containing the user's credentials.
	f, err := os.OpenFile(o.out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(body)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if err = errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(o.out)
		return err
	}
	fmt.Println("已生成候选配置；使用 validate/render 审阅，再用 apply --config 应用：", o.out)
	return nil
}
