# Implementation contract

Historical design contract retained for implementation traceability. Agent labels
below record the original division of work; current code and go.mod define the
actual API. GBOX is an independent MIT implementation; no dun source is included.
The Go module and runtime identifiers remain vpskit.

## model package API (agent 1 creates exact exported names)
```go
const Version = "0.2.1"
const CoreVersion = "1.14.7"
var Kinds = []string{"reality","anytls","ws","hy2"}
type External struct { Server string `json:"server"`; Port int `json:"port"`; SNI string `json:"sni"` }
type Target struct { Mode string `json:"mode"`; Server string `json:"server"`; Port int `json:"port"`; SNI string `json:"sni"` }
type Node struct { Enabled bool `json:"enabled"`; Name string `json:"name"`; Port int `json:"port"`; UUID string `json:"uuid,omitempty"`; Password string `json:"password,omitempty"`; PrivateKey string `json:"private_key,omitempty"`; PublicKey string `json:"public_key,omitempty"`; ShortID string `json:"short_id,omitempty"`; Host string `json:"host,omitempty"`; Path string `json:"path,omitempty"`; CDN bool `json:"cdn,omitempty"`; Hop string `json:"hop,omitempty"`; HopSeconds int `json:"hop_seconds,omitempty"`; Obfs string `json:"obfs,omitempty"`; ObfsPassword string `json:"obfs_password,omitempty"`; Fingerprint string `json:"fingerprint,omitempty"`; Target *Target `json:"target,omitempty"` }
type State struct { Schema int `json:"schema"`; CoreVersion string `json:"core_version"`; Server string `json:"server"`; Domain string `json:"domain"`; RealityMode string `json:"reality_mode"`; External External `json:"external"`; Fingerprint string `json:"fingerprint"`; IPv6 bool `json:"ipv6"`; FallbackPort int `json:"fallback_port"`; WSInnerPort int `json:"ws_inner_port"`; CertificateMode string `json:"certificate_mode"`; Email string `json:"email"`; Nodes map[string]*Node `json:"nodes"` }
type Paths struct { Etc, Data, Lib, Self string }
func PathsAt(root string) Paths // empty root => Linux absolute production paths; prefix otherwise
func (p Paths) State() string // Etc/state.json
func (p Paths) Applied() string // Etc/applied-state.json
func (p Paths) Config() string // Etc/server.json
func (p Paths) Cert() string // Etc/tls/fullchain.pem
func (p Paths) Key() string // Etc/tls/privkey.pem
func (p Paths) Core() string // Lib/sing-box
func (p Paths) Exports() string // Data/exports
func New() (*State,error) // all nodes enabled defaults, blank server/domain, random credentials, IPv6 false default
func Validate(s *State) error // input/injection/port/key-pair/target/CDN checks; accepts schema1 then normalizes to2
func Clone(s *State) *State
func Load(path string) (*State,error) // bounded JSON; NOT validate blank template
func Encode(s *State) ([]byte,error)
func EffectiveTarget(s *State, kind string) Target // self maps127.0.0.1:fallback & domain; external otherwise; node override
func EffectiveFingerprint(s *State, n *Node) string
func CertDomains(s *State) []string // self enabled reality/anytls + enabled WS + HY2
func NeedsCert(s *State) bool
func NeedsWeb(s *State) bool // any self target or enabled WS
func HopRange(value string) (start,end int,err error) // blank =>0,0,nil
type Port struct { Protocol string; Number int; Purpose string }
func Ports(s *State, internal bool) []Port
```

## Other package contracts
* `internal/core`: `func Render(s *model.State,p model.Paths)([]byte,error)` server JSON. `func Download(ctx context.Context, version,destination string) error` official musl package, SHA256 GitHub metadata verification, candidate file only; never replace running core. `func Check(ctx context.Context,binary,config string) error`; `func Probe(ctx context.Context,t model.Target) error` TLS1.3+h2 with verification and loop guard responsibility main/platform. Agent 2 owns entire package.
* `internal/client`: `func Render(s *model.State)(map[string][]byte,error)` names sing-box.json, sing-box-outbounds.json,mihomo.yaml,links.txt; no AnyTLS Reality in mihomo or URI. No filesystem writes. Agent 3 owns.
* `internal/platform`: `type Runner func(context.Context,string,...string)([]byte,error)`; `type Manager struct{Paths model.Paths; Run Runner; Init string}`; `func New(p model.Paths)*Manager`; methods `Preflight(ctx,s)error`, `Install(ctx)error` writes services but snapshots/restoration handled main installer; `Start(ctx,s)error`,`Stop(ctx)error`,`Healthy(ctx,s)error`,`Enable(ctx,s)error`,`Status(ctx) (map[string]bool,error)`,`Hop(ctx,s)error`,`ClearHop(ctx)error`,`Uninstall(ctx)error`,`BBR(ctx,mode string)error`,`Logs(ctx)(string,error)`. Need pure exported `ServiceFiles(p,init string)(map[string][]byte,error)`, `HopRules(s) (string,error)` for testing/audit. Init systemd/openrc detect. Service names vpskit-core/vpskit-web; web executes Self serve; hop executes Self hop-apply. Boot and cron renewal Self renew. All mutations Linux guarded; use ExecContext timeout. Don't run service self hop commands synchronously when main holds management flock (use direct nft call for apply). No package installs unless essential platform prereqs; report dependencies. Agent4 owns.
* `internal/cert`: `type Options struct{ Token string; Staging bool }`; `func Ensure(ctx context.Context,s *model.State,p model.Paths,o Options) error` skip if no cert; mode files validates existing; cloudflare uses token option or Etc/cloudflare-token file (0600), existing valid cert covering names and >30d skips; DNS01 ACME via x/crypto/acme, preserve account, context timeouts, cleanup own TXT only; validate cert/key and atomic safe pair replacement. `func Validate(s,p)error` required names, expiry, key match; `func Expiry(p)(time.Time,error)`; no logging credentials. Network mockable injected endpoint/client if practical. Agent5 owns.
* `internal/web`: `func Serve(ctx context.Context,s *model.State,p model.Paths) error`; `func Handler(s,p) (http.Handler,error)` for default site static p.Data/site (no credentials), path exact WS reverse proxy127.0.0.1:inner and TLS on WS public port; authenticated HTTPS subscription at /sub/TOKEN/FORMAT, generated from committed applied-state, with optional dedicated NAT-aware listener; public static assets never expose private export files. See docs/SUBSCRIPTIONS.md (2026-12-10 requirement correction). self fallback127.0.0.1:fallback serves verifiedTLS1.3+h2. TLS hot reload cached valid pair preserving old on load errors. Context cancel closes listeners all; fail startup closes partial listeners. No ACME loop here (separate scheduled renew). Agent6 owns.
* `internal/backup`: `func Create(ctx context.Context,p model.Paths,destination,password string,includeToken bool)error`; `func Read(ctx context.Context,source,password string)(map[string][]byte,error)` authenticated versioned AES-GCM+scrypt bounded, include state from applied-state (refuse mismatch/uncommitted changes), cert,key,site; token excluded default. `func RestoreAssets(p model.Paths, files map[string][]byte)error` only fresh install, forbid traversal/symlinks/duplicates/oversize; main responsible transactional installation and server address change. Agent7 owns.
* Agent8 owns `docs/ACCEPTANCE.md`, `docs/ARCHITECTURE.md`, `tests/` harness only; independent audit requirements and test plan Linux matrix; no success claim without evidence. Integration CLI contract below. May write Go tests tests/ that import internal modules only after contract API known. Main handles top-level README, LICENSE, actual report.

## CLI contract (main integrator)
`version`, `init --out FILE` writes new random template, `validate --config FILE`, `render --config FILE --out DIR` offline (server/config + all client exports; cert paths production default), `install --config FILE [--token-file FILE] [--core-file FILE]`, `configure` interactive initially state defaults, `apply [--config FILE]`, `serve`, `renew`, `doctor`, `status`, `logs`, `export [--out DIR]`, `backup FILE [--include-token] [--password-file FILE]`, `restore FILE --server ADDRESS [--password-file FILE] [--token-file FILE]`, `upgrade VERSION`, `rotate KIND`, `hop-apply`, `hop-clear`, `bbr on|off|status`, `uninstall --yes [--purge]`. Installation refuses unsupported OS/init before changes, candidate binary & service files transactional, no global firewall rewrites, preserve old state and artifacts on failure, saved applied snapshot separate from editable state. Main also creates useful interactive menu/prompts.

Integration baseline self+all four default endpoints VLESS TCP443, AnyTLS TCP9443, WS TLS TCP8443 ->127.0.0.1:10080, HY2 UDP443, fallback127.0.0.1:24443. HY2 hop optional disabled; salamander optional; no insecure TLS. DNS and cloud security groups require explicit separate setup. License MIT own implementation, do not import repo sources.
