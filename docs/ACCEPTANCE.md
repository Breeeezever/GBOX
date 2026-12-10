# VPSKit Go 0.2.1 验收与证据

日期：2026-12-03。以 CONTRACT.md 为需求基线，本文记录证据范围、复现方法和仍需完成的系统验收。最终发布二进制哈希、全量测试事件及 PASS/FAIL/SKIP 数量由主线 TEST-REPORT.md 汇总；本文不推算未知数量。旧 Python 版本与其历史报告保留，不计入 Go 0.2.1 的测试结果。

主线最终回归使用更新后的 Windows CLI，全部测试环境变量开启。evidence/release-021.jsonl 记录 11 个包 PASS、522 个 test PASS 事件（含 subtests，不含包级 PASS）、4 个 SKIP（均为 Windows symlink 限制）、0 FAIL。go vet 退出码 0；7 项 shell 语法检查退出码均为 0。统计与证据归档由主线 TEST-REPORT.md 汇总；这些结果不扩展 Linux 或真实 Cloudflare/ACME 的验证范围。

新增 NAT 端口支持的配置与限制见 [NAT.md](NAT.md)，2026-12-10 Windows/Linux 实际执行结果见主线 [TEST-REPORT.md](../TEST-REPORT.md)；下文原始 0.2.1 证据保留为历史范围。

## 当前证据与边界

| 层级 | 已有证据 | 结论边界 |
|---|---|---|
| 模型、生成器、事务、备份及 CLI | Go 包测试、故障注入、离线命令与交互向导回归；最终执行范围见 TEST-REPORT.md | 替身与临时文件测试不能证明实际系统服务、Unix 权限或断电恢复 |
| 真实核心语法检查 | 便携 sing-box 1.14.7 与 Mihomo 1.19.34 的原生配置检查；指纹、跳跃和混淆导出字段检查 | 语法通过不能替代握手、转发和长期运行 |
| Windows amd64 真实回环 | 修正后连续三轮 sing-box 四协议、Mihomo 三协议 actual 全部 PASS；HY2 错误 CA 与错误 SNI 负向检查也均 PASS | 所有监听及目标均为 loopback；不是 Linux、公网、CDN 或跨 VPS 结果 |
| 证书 DNS01 | 本机 ACME/Cloudflare mock，包含订单、DNS01、CSR、证书激活、账户复用及失败清理 | 未使用真实 Cloudflare Token，未修改生产 DNS，未完成真实 ACME 签发或续期 |
| Linux 构建 | linux/amd64、linux/arm64 交叉编译 | 不是 Linux 执行、安装、服务或内核验收 |
| Linux 与公网 | 下方矩阵和规程待执行 | 所有实机组合仍为未验证 |

Mihomo 回环修正、信任策略和三轮结果见 evidence/MIHOMO-LAB.md。evidence/mihomo-interop.jsonl 中的早期失败原样保留，只作为历史诊断证据；不能删除、改写或当作修正后当前结果。其他原始事件文件的范围、时间与最终发布版本对应关系由主线报告说明。

本轮没有真实 Linux VPS 安装、systemd/OpenRC 启动与无人干预恢复、nftables/BBR 系统修改、生产核心下载、公网协议连接或跨 VPS 迁移证据。未设置测试所需环境变量时的 SKIP 必须显式保留；不得把交叉编译、mock 或回环成功写成上线验收通过。

## 需求矩阵

| ID | 需求与可检查结果 | 自动覆盖/审阅入口 | 必须追加的真实证据 |
|---|---|---|---|
| R01 | 四协议默认开启；独立随机凭据；IPv6 默认关闭 | State 往返、默认监听与 CLI init | 随机源失败、模板交互填写 |
| R02 | VLESS TCP443、AnyTLS TCP9443、WS TLS TCP8443、HY2 UDP443；内环 10080/24443 | TestDefaultPortsAndGeneratedListeners | ss 监听与非回环可达 |
| R03 | TCP443/UDP443 可共存；VLESS/AnyTLS 同 TCP443 拒绝；内环冲突拒绝 | TestRejectTCP443ConflictAcrossGenerators；模型/核心/客户端一致拒绝 | 已占端口 preflight，IPv4/IPv6 双栈冲突 |
| R04 | AnyTLS 必须保留 REALITY、公钥、短 ID、SNI、密码和 9443 | TestAnyTLSRealityExportAndSecretBoundary | 官方 sing-box check 与实际连接 |
| R05 | mihomo/URI 不导出 AnyTLS REALITY；其他三协议可用 | 导出私钥/密码边界断言、客户端包测试 | mihomo -t；实际前端导入，不能只按 YAML 文件名推断兼容 |
| R06 | 每节点 target/fingerprint 覆盖；self 与 external 按节点解析 | TestPerNodeTargetFingerprintAndCDN | TLS1.3+h2 验证、DNS 别名/本机网卡回环拒绝 |
| R07 | WS 精确路径反代；外部 TLS 与内部明文分离；CDN endpoint/Host/SNI 一致 | 生成器 WS 内环/CDN 断言；web 包测试 | 真正 WS 客户端；CDN Full strict 与源站链路 |
| R08 | HY2 跳跃范围、间隔与核心导出一致；只管理独立 UDP nft 表 | TestHopRulesMatchClientAndDoNotRewriteGlobalFirewall | nft -c / 实际加载、连接、重启、清理及其他防火墙表不变 |
| R09 | salamander 可选；TLS 验证始终开启；导出无私钥 | 递归 TLS/私钥断言；模型/客户端测试 | 开启混淆后端到端；错误密码失败 |
| R10 | 证书域名由已启用 self/WS/HY2 合并；external-only 无本地证书需求 | TestDisabledNodesAndExternalOnlyCertificateBoundary | ACME staging DNS-01；续期、域名变化、权限、热载入 |
| R11 | state/applied-state 独立；失败回滚用上次成功状态 | tests/transaction_test.go 的 Engine 替身集成测试 | 服务启动失败/kill -9 后重进、持久性与权限 |
| R12 | 安装事务涵盖核心、管理程序、服务文件、启用状态、证书与导出 | Engine Prepare/ExtraRoots 的快照回滚断言；app/store 审阅 | 真正安装升级失败、服务 daemon-reload、崩溃恢复 |
| R13 | systemd/OpenRC、守护、自启、单独续期任务；管理锁不自递归死锁 | TestServiceTemplatesUseOwnedExecutable；平台源码审阅 | 各 init 实际运行、定时器、超时、重启 |
| R14 | 版本化认证加密备份；默认不含 token；拒绝未提交状态 | backup 包与 tests/backup_test.go 实际加密往返及事务恢复 | 第二台 VPS 恢复、改地址、保留凭据、失败回滚 |
| R15 | 无副作用离线 init/validate/render；导出与库输出一致 | TestCLIOfflineLifecycle（显式本地二进制） | 发布二进制同一 SHA256 的 Linux 执行 |
| R16 | 上线前拒绝不支持 OS/init；校验候选核心、不覆盖正在运行核心 | app/core/platform 源码与包测试 | musl amd64/arm64 实机、下载中断、校验失败 |
| R17 | renew/doctor/status/logs/upgrade/rotate/restore/uninstall/bbr 入口及交互菜单 | 主集成者 CLI 测试与人工验收 | 每条命令成功/失败码、并发、断网、重启 |
| R18 | 卸载只清自有资产；purge 有明确凭据策略；不移除共享依赖 | 平台/主程序审阅 | 保留/清除两路径；全局 nft/系统软件包不变 |
| R19 | 私有导出和凭据权限；订阅须独立令牌鉴权；静态站无秘密 | 导出私钥断言；web/backup/store 包测试 | Unix 0600/0700、站点越界/symlink、日志脱敏 |
| R20 | 远端 HTTP、持续下载和 UDP；迁移及长期运行 | 本轮未覆盖 | 独立网络客户端、持续运行、证书轮换与内存/进程观察 |
| R21 | NAT 本机监听与公网端口分离；分别检查冲突及目标回环；导出与监听保持一致 | model/client/platform 的 NAT 用例、TestNodeNATMappingPreviewCandidateAndReset、TestActualNATCoreLoopback | 服务商映射与主机入站分别核对；外部 TCP/UDP 握手、重启及资源余量；不以本地转发替代公网验收 |

## 本地自动测试与回环复现

从仓库根目录运行。使用已准备好的便携工具链、模块缓存和本机核心，不安装工具或下载依赖。Windows 工作区示例：

~~~powershell
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
& ../go-task.ps1 test -count=1 -v ./...
~~~

全量运行的最终原始输出、退出码及事件统计归主线 TEST-REPORT.md。CLI 离线集成测试需 VPSKIT_TEST_BINARY，真实核心回环需 VPSKIT_SING_BOX，Mihomo 的原生检查与真实连接还需 VPSKIT_MIHOMO。未提供变量时对应测试明确跳过。下列路径是当前工作区示例；发布复核时必须换成实际验收二进制，并记录其版本和 SHA256：

~~~powershell
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
$env:VPSKIT_TEST_BINARY = (Resolve-Path '../vpskit-check.exe').Path
$env:VPSKIT_SING_BOX = (Resolve-Path '../core-check/sing-box.exe').Path
$env:VPSKIT_MIHOMO = (Resolve-Path '../core-check/mihomo.exe').Path
& ../go-task.ps1 test -count=1 -v ./tests
# 只复现核心实验时：
& ../go-task.ps1 test -count=1 -v ./tests -run TestActualCoreLoopback
# 交互向导默认值保留与布尔回答重输：
& ../go-task.ps1 test -count=1 -v ./cmd/vpskit -run 'TestWizardEnterPreservesCustomConfiguration|TestBooleanAnswersRejectTypos'
~~~

CLI 集成只运行 version/init/validate/render；wizard 回归调用真实交互函数但不激活系统服务。临时状态、证书与生成配置写入测试目录；Services/Runner 替身不执行真实系统命令。

真实核心实验先对原样生产渲染配置执行 check/-t，再用副本调整 loopback 地址、临时 SOCKS 端口和本地 echo 所需的私网路由。生产导出保持证书验证及私网拒绝策略。WS 经过真实 Go web TLS 反代，self 回落验证 TLS1.3+h2。进程以 Kill/Wait 清理，web 取消上下文后等待退出，echo 关闭；没有系统 CA 安装或外站代理流量。

Mihomo 先通过独立 DIRECT echo 确认转发引擎真正就绪，不能只等待 TCP 端口开放；待测协议请求不通过重试掩盖错误。测试用临时根证书指纹建立 WS/HY2 的原生信任，仍校验签名、链、有效期与域名。HY2 wrong-ca/name 必须失败，未使用 skip-cert-verify。临时根证书指纹与浏览器 client-fingerprint 不同；测试 pin 不进入生产导出，公共/系统 CA 场景仍须真实证书验收。

本地真实核心证据所用 SHA256：

- sing-box 1.14.7：314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3
- Mihomo 1.19.34：5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147

## Linux 实际验收矩阵

每个正式声明支持的组合都独立留证，空白格一律“未验证”。至少覆盖 Debian/systemd、Ubuntu/systemd、Alpine/OpenRC，分别 amd64、arm64。记录发行版精确版本、内核、架构、init、IPv4/IPv6、工具版本、二进制 SHA256、测试时间、提交或源码包 SHA256；不得把模拟 Runner、容器 PID1 或交叉编译记为宿主服务验收。

| 组合 | 安装/四协议 | 重启/守护 | 签发/续期 | 跳跃/BBR | 回滚/迁移/卸载 |
|---|---|---|---|---|---|
| Debian systemd amd64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |
| Debian systemd arm64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |
| Ubuntu systemd amd64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |
| Ubuntu systemd arm64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |
| Alpine OpenRC amd64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |
| Alpine OpenRC arm64 | 未验证 | 未验证 | 未验证 | 未验证 | 未验证 |

## Linux 分阶段执行规程

以下是供获授权的一次性 VPS 执行的规程，本轮未执行。系统变更只在可恢复快照的隔离 VPS 上进行。使用自己的域名、证书和私有日志目录；不要直接使用文档中的 example.com/192.0.2.10。测试日志不应包含私钥、密码、Token、完整客户端配置或备份口令。

1. 将已审核源码、匹配 Linux 架构的 Go/核心/CLI 及缓存依赖事先带入。记录 uname -a、cat /etc/os-release、ps -p 1 -o comm=、go version、vpskit version、核心版本和 sha256sum。预置依赖按最终 README 明确准备，不把测试工具自动安装嵌入 harness。
2. 以普通用户运行离线测试，保存退出码、SKIP、stdout/stderr；随后使用官方核心执行 sing-box check -c /path/to/render/server.json 和客户端配置检查。server.json 的证书路径须指向真实有效测试证书；离线 render 默认生产路径，先确认实际输出位置。mihomo -t -f /path/to/mihomo.yaml 单独留证。语法通过只记语法通过。

~~~sh
umask 077
mkdir -p acceptance-evidence
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go version > acceptance-evidence/go-version.txt
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off VPSKIT_TEST_BINARY=/absolute/path/vpskit go test -count=1 -v ./tests > acceptance-evidence/integration.txt 2>&1
rc=$?
printf '%s\n' "$rc" > acceptance-evidence/integration.exit
# 查看 exit 及 SKIP；非 0 停止后续发布验收。
~~~

3. 安装前保存 ss -lntup、nft list ruleset、服务 active/enabled、现有 vpskit 文件权限与哈希。建立有效配置：vpskit init --out /private/candidate.json，填写地址、域名、证书模式及 WS Host；运行 validate。DNS A/AAAA、CDN 与云安全组单独记录，不能由 init 成功推断已就绪。
4. 由操作员显式运行 vpskit install --config /private/candidate.json --core-file /absolute/path/sing-box --chain-file /private/fullchain.pem --key-file /private/privkey.pem（files 模式）；证书须覆盖实际域名。Cloudflare 路径单独使用 --token-file，并先核对 staging 的真实配置入口；若 CLI 没有 staging 开关，不能凭空写出可执行参数，使用 cert 包测试注入或由集成者提供验收入口。观察首次启动、doctor/status 退出码和日志。
5. 用 ss -lntup 验证 TCP443/9443/8443、UDP443 与 loopback-only 10080/24443，确认 AnyTLS 没占 TCP443。用独立客户端分别导入 sing-box 四协议和 mihomo 三协议：请求受控远端 HTTPS、持续下载、HY2 UDP 应用，核对目标站证据。WS 客户端必须经过公网 TLS 反代；仅 curl 默认网站不算 WS 成功。
6. 分别验证 self 和 external、混合节点 target/fingerprint、WS 直连和 CDN、HY2 固定端口/跳跃/混淆、IPv6。external 必须证书验证成功、TLS1.3+h2；对域名解析到本机 listener 的目标必须拒绝，不能产生连接递归。记录每个变体的配置差异和客户端结果。
7. 开启跳跃前先 nft -c 校验生成文件；操作员运行 hop-apply，核对只有自有表变化，从远端观察实际 UDP 目的端口变化；hop-clear 后原第三方表不变。BBR 单独记录 sysctl 与持久配置的前后值，off 要恢复原值。仅看到生成规则不计内核验收。
8. systemd 检查 systemctl status/is-enabled vpskit-recover vpskit-core vpskit-web vpskit-hop vpskit-renew.timer，journalctl -u vpskit-core -u vpskit-web；OpenRC 检查 rc-service 与 rc-update show、每日任务和 cron 实际运行。人为结束核心/站点子进程，观察守护重启；系统重启后再完成四协议、跳跃、BBR、续期调度核对。external-only 应不启动不需要的 web 进程；依赖单元的跳过或成功空操作状态须与实际进程区分。
9. 证书：先 staging 签发；观测正确 TXT 清理、account 保留、Token 日志脱敏、有效期大于 30 天时跳过。测试续期失败仍用旧证书、SAN 增减、密钥不匹配、临时无效替换、过期、DNS 权限不足。续期成功后，从新连接观察新 serial/SAN；热载入失败不能替换内存中有效证书。HY2 核心的证书刷新与 web 热载入分别验收。
10. 失败矩阵逐项执行：无效配置、TCP443 占用、无效核心、下载/摘要失败、签证失败、启动失败、健康失败、Enable 失败、Prepare 失败。每次比较 state/applied-state/server/exports、核心、自管理程序、服务文件/启用状态、证书和 nft。先部署443，再手改 state 为4443，诱发失败：恢复后 state 与 applied 都应是443，核心和导出仍指向443；旧配置须仍能远端连接。无效候选不得先停旧服务。
11. 中断：在候选校验后、停止后、文件写入后、服务启动后和提交前分别强制终止管理进程；再次进入管理命令触发 journal 恢复。保留未恢复 journal 时应报错，不得继续覆盖。重启后检测持久日志及目录 fsync 边界。不得把单次 goroutine 异常当作断电恢复证明。
12. 在源 VPS 创建 backup，确认默认不含 Token、applied 与手改未应用 state 不一致时拒绝。错误密码、篡改、截断、超限、重复/越界/符号链接资产均应拒绝。到第二台干净 VPS restore --server 新地址，核对所有 UUID/密码/REALITY 公私钥/网站不变，地址已更新，再跑四协议。非空目标应拒绝覆盖；失败恢复不能损坏旧资产。
13. 逐项测试 rotate、upgrade、并发 apply/renew/hop（管理锁无自递归超时）、status/logs/doctor、uninstall --yes 和独立 purge 路径。确认订阅无令牌/旧令牌返回 404、Unix 权限及原第三方防火墙/共享软件包保留。卸载前后留存可核对证据。

## 启动恢复专项验收

已确定的机制：recover-boot gate 在业务服务之前恢复未提交事务的文件、daemon 定义及 enabled 状态；gate 内不同步 Start/Stop/Hop/RestoreActive，防止等待自身依赖。已提交事务只清理 journal；恢复失败保留诊断记录并阻止继续激活。忙锁放行必须同时核对真实锁文件 inode 对应的 /proc/locks 内核所有者，以及 journal 的 activation OwnerPID；文件里写入的 PID 不能代替锁所有权。回滚前清 activation 标记。

当前接线中，core 固定强依赖 web/hop，确保候选关闭可选功能时，恢复需要的服务仍在本轮 init 启动图中。service-needed 只支持 web，读取并校验与 serve 相同的 running-state；恢复 gate 后执行，false 为 systemd ExecCondition 跳过或 OpenRC 成功空操作，读取/校验失败则阻止启动。boot hop 跳过 generic Recover，在 gate 后读取已提交配置；无跳跃时 ClearHop 清理自有表。锁忙仅在内核持锁 owner 与 journal activation 匹配时跳过重复工作，此时主 Apply/回滚已直接完成 Hop。上述依赖与 guard 已接线并通过源码及替身测试复核；真实 init 调度及恢复结果仍须 Linux 实测。

在可销毁 Linux VPS 保存有效 all4/self/hop 部署和第三方 nft 基线，分别执行旧 self/WS/hop → 候选 external-only/无 hop，以及反方向切换。在服务注册变化后、commit 前中断管理进程并重启，保存以下输出、退出码和启动日志：

~~~sh
systemctl cat vpskit-recover.service vpskit-hop.service vpskit-core.service vpskit-web.service
systemctl show -p Requires -p Wants -p After -p Before vpskit-core.service vpskit-web.service vpskit-hop.service
journalctl -b -u vpskit-recover -u vpskit-hop -u vpskit-web -u vpskit-core --no-pager
systemctl is-active vpskit-recover vpskit-core vpskit-web
systemctl is-enabled vpskit-recover vpskit-core vpskit-web vpskit-hop vpskit-renew.timer
ss -lntup
nft list ruleset
# OpenRC 对应检查：
rc-status -a
rc-update show default
rc-service vpskit-recover status
rc-service vpskit-core status
rc-service vpskit-web status
~~~

恢复后的文件、监听、进程、启用关系及 nft 状态须与旧成功部署一致，旧协议应可从远端继续连接。external-only 不应残留无用的 web 监听；恢复为 self/WS/hop 时所需服务必须自动启动，无需手工 recover 或 restart。注意 systemd oneshot/ExecCondition 与 OpenRC 成功空操作的状态并不等于进程正在运行，不能只按 is-active 判断协议可用性。

另覆盖首次安装尚无 applied、Committed 清理失败、reload 失败、需求 query 失败、锁归属不一致、启动恢复与人工 apply/renew 并发；在候选校验、停止服务、写文件、启动服务及提交前等位置分别中断。检查失败是否关闭 gate、保留 journal，且不误放行旧核心读取候选文件。实际断电与重启结果必须与替身/模板测试分开记录。

## 发布判定与记录模板

每条记录包含需求 ID、版本、OS/架构/init、源码与二进制哈希、命令、开始/结束时间、退出码、预期、实测、日志相对路径、PASS/FAIL/SKIP/未执行和限制。秘密原件由操作员保管，对外只提供脱敏结果和哈希。没有命令与原始输出、未设置变量导致跳过、未提供实际凭据或未测平台时，记录为未验证。

阻止发布验收的例子：接受同 TCP443 冲突、AnyTLS 丢失 REALITY、生产导出关闭 TLS 验证、负向 TLS 用例被接受、失败后 state/applied/config 不一致、非自有防火墙被重置、备份未认证、无效证书替换旧可用证书，或启动恢复需求判断失败仍放行业务服务。

Go 0.2.1 当前本地互通结果已按 evidence/MIHOMO-LAB.md 更新。真实 Linux 安装与无人干预启动恢复、Unix 权限、真实 Cloudflare/ACME、CDN、公网 UDP、长期运行及跨 VPS 迁移继续保持未验证。最终发布范围与全量测试统计见 TEST-REPORT.md。
