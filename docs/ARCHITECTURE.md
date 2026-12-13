# GBOX 0.4.1 架构与边界

`cmd/vpskit` 将菜单、节点、域名、DNS、证书、授权、订阅、系统内核与更新分开处理。命令只为特定操作构造候选配置。`internal/model` 负责状态校验和端口范围，`internal/app` 统一执行应用与回滚。命令示例见 [运维手册](OPERATIONS.md)。下方历史实验按原版本保留。

- `update` 先确定版本和范围。`internal/core` 共用发行包下载、路径约束、平台选择、摘要校验和临时文件发布逻辑。管理器变更由验证后的候选进程在取得管理锁后执行，新旧程序不会互相等待同一把锁。
- `domain`、`node` 和 `subscription` 的预览只读取配置。离线候选以独占方式新建文件。在线修改拒绝丢弃未提交编辑。由 `configure` 导入的授权在事务快照之后保存，独立的 `cf login` 可在部署前保存授权。
- 跳跃端口段由 `model.HopRanges` 统一解析。预检、导出、映射、nft 规则与健康检查使用同一范围。系统包升级单独执行，BBR 单独保存 sysctl 原值。

## 数据与信任边界

配置经过 model.Load → model.Validate。Load 允许未填写地址的 init 模板；渲染和部署前须校验完整候选。Python schema1 输入兼容读取并规范化为 schema2，未知 schema 拒绝。model.New 使用系统随机源生成凭据，Clone 深复制节点与 target；生成器不修改调用者配置。

| 状态文件 | 含义与使用者 |
|---|---|
| state.json | 可编辑候选；手工修改不代表部署成功 |
| applied-state.json | 最后成功提交快照；生产导出、备份及回滚的已应用基线 |
| running-state.json | 当前启动配置；serve 和 service-needed web 使用同一原子快照；Apply 在激活前写入，boot 回滚恢复旧值 |

校验覆盖有界 JSON、地址和域名/SNI、端口及内部监听冲突、凭据、X25519 公私钥对应、重复或保留节点名、WS Host/路径、CDN 域名限制和跳跃范围。平台另检查端口占用及 external 目标解析到本机监听的循环风险。

状态、服务端配置、客户端导出、TLS 私钥、Cloudflare Token、ACME account 与备份口令均按秘密处理。客户端导出含访问密码/UUID，不能含 REALITY 私钥。默认站点只读取 Data/site 的公开资产。HTTPS 订阅路由使用独立令牌鉴权，读取 applied-state 并按内容摘要复用客户端数据；不公开私有文件目录。订阅端口、SAN、健康检查与回滚复用现有生命周期，设计与命令见 [SUBSCRIPTIONS.md](SUBSCRIPTIONS.md)。备份默认排除 Cloudflare Token；订阅令牌随加密状态备份保存。

## 包与依赖方向

| 包 | 职责与边界 |
|---|---|
| cmd/vpskit | 参数、交互向导/菜单、退出码、Linux/权限保护、管理锁和跨包编排 |
| internal/diagnostics | 汇总服务、证书、订阅、容器资源与事务状态，供文本与 JSON 面板共用 |
| internal/planner | 比较候选配置与已应用配置，判断变更范围和是否需要重启服务 |
| internal/updater | 识别管理器构建，计算管理器和核心的升级范围，校验发行渠道 |
| internal/model | 版本化状态、路径、默认凭据、校验、逐节点 target/fingerprint、证书域名与端口拓扑 |
| internal/core | 纯服务端配置生成；候选核心下载/摘要核对、check 与 TLS1.3+h2 探测；不直接覆盖运行核心 |
| internal/client | 纯 sing-box/Mihomo/URI 生成；无文件写入，统一使用 model 语义 |
| internal/app | 候选准备、检查、服务生命周期、事务提交/回滚与启动恢复；只读服务需求查询 |
| internal/store | 原子写入、事务快照/journal、崩溃恢复、管理根与符号链接边界 |
| internal/platform | Linux preflight、systemd/OpenRC、自有 nft 表、BBR、日志、状态、卸载；Runner 可替身，ServiceFiles/HopRules 可离线审阅 |
| internal/cert | files 验证或 Cloudflare DNS-01；account 持久化、限定 TXT 清理、有效期/SAN/key 检查、安全替换证书对 |
| internal/web | Go TLS 站点、自建 REALITY 回落、WS 精确路径反代、证书热载入、启动失败清理与上下文停止 |
| internal/backup | 有界版本化 AES-GCM+scrypt 备份、认证读取、安全资产恢复；安装与地址变更由主事务负责 |
| tests | 跨包生成/状态/备份/事务、预构建 CLI 离线生命周期与真实便携核心回环；不执行真实安装 |

model 是共同数据层；core/client/web/platform/cert 不各自推断目标、指纹或域名集合。app 与命令层安排副作用；生成成功、原生核心检查、服务健康及提交是独立门槛。

## 监听与协议关系

下表为默认端口，公网端口及两类内部端口均可配置。

| 用途 | 对外监听 | 终止与后端 | 客户端支持 |
|---|---|---|---|
| VLESS REALITY Vision | TCP443 | sing-box；self 指向 loopback24443，或 external | sing-box、Mihomo、VLESS URI |
| AnyTLS REALITY | TCP9443 | sing-box；独立密码和 REALITY 密钥 | 原生 sing-box JSON；Mihomo 与通用 URI 省略 |
| VLESS WS TLS | TCP8443 | web 终止 TLS → 127.0.0.1:10080 的 sing-box 明文 WS | sing-box、Mihomo、VLESS URI；CDN 可选 |
| HY2 | UDP443 | sing-box QUIC/TLS；可选 salamander、端口跳跃 | sing-box、Mihomo、HY2 URI；具体导入器能力另验 |
| self 回落 | 127.0.0.1:24443 TCP | web TLS1.3+h2，使用 Domain 有效证书 | REALITY 握手回落目标 |

TCP443 与 UDP443 可以共存；同 TCP 端口冲突必须拒绝，检查范围包括公网 TLS、WS 内部端口及 self 回落。内部监听保持 loopback。

RealityMode/External 提供全局默认，reality/anytls 节点分别可用 Target 覆盖。self 映射到 127.0.0.1:FallbackPort、SNI 为 Domain；external 使用 Server/Port/SNI，要求证书验证及 TLS1.3+h2。节点 Fingerprint 可覆盖全局值。

WS 直连时连接 VPS 地址，Host/SNI 使用节点 Host；CDN 时连接 Host 域名，Host/SNI/路径保持一致。CDN 域名不得与启用 self 目标的直连域名冲突。HY2 跳跃范围及间隔由模型统一解析，客户端导出与自有 nft UDP 规则一致；Mihomo hop-interval 按其原生字段要求输出秒数字符串。只管理 inet vpskit 表，不执行 flush ruleset。IPv6 默认关闭，开启仍需验证 DNS、路由和云安全组。

交互向导提供逐节点开关、名称、公网端口、指纹、self/external、external 端口，以及 fallback/WS 内部端口、WS 直连/CDN、HY2 跳跃/混淆、证书模式入口。回车保留已有 external 端口与跳跃范围；布尔输入支持中英文并拒绝拼写错误。salamander 可从受限密码文件更新，提示不回显秘密；菜单恢复可传 Token 文件。

## 应用事务与失败恢复

正常 Apply 顺序：完整校验 → 恢复旧 journal → 读取 applied 基线和服务 active/enabled → 快照管理资产 → Prepare 候选核心/证书/服务文件 → 生成服务端和客户端配置 → 用候选核心原生检查 → 停止旧服务 → 原子写配置/state/running/导出 → 直接应用跳跃 → 标记 activation → 启动及健康检查 → 设置启用关系 → 写 applied-state → 持久提交并清理。

快照默认包含 Etc、Lib、Exports、site 与 Self，系统服务/调度文件通过 ExtraRoots 纳入。BeginWithOverrides 在私有 stage 中完成快照，并用旧 applied 覆盖 editable state 的回滚基线后，才发布 journal。应用失败恢复文件、核心和管理程序、服务定义、enabled/active、证书、导出及跳跃；手改候选不得成为旧部署的恢复来源。校验失败不能先停服务。

journal 和快照包含秘密，严格限制权限与可恢复根。提交前中断恢复旧状态；已持久提交仅清理。提交写入失败允许回滚；提交后的清理失败报告待清理，不能回滚成功部署。恢复失败保留诊断记录并阻止继续覆盖。文件/目录 fsync、rename 与断电持久性仍需 Linux 实机验收。

管理锁串行协调 apply、renew 和 hop 等变更。持锁应用直接调用平台 nft 操作，不能同步调用再次争锁的 CLI。续期独立于 web；Stop 不停止正在执行 Apply 的 renew.service，自身仅在显式卸载时停止。

## 启动恢复与可选服务

vpskit-recover 是 core/web/hop 的前置 gate。RecoverBoot 对未提交事务清 activation 标记、恢复文件、reload 服务定义、恢复 enabled 并清理 journal；已提交事务仅清理。gate 内不调用同步 Start/Stop/Hop/RestoreActive，避免等待自身依赖。

core 固定强依赖 web 和 hop：systemd 使用 Requires/After，OpenRC 使用 need。恢复 enabled 不会重建已排队的 init 启动图，因此依赖不随候选是否需要站点/跳跃而移除。

service-needed 只支持 web，是不取管理锁的只读查询；它读取并校验 running-state.json，与 serve 使用同一快照。gate 恢复后才执行需求 guard：true 启动 web；false 在 systemd 中由 ExecCondition 跳过，在 OpenRC 中成功空操作，不监督或反复重启无用进程。读取、校验或未知 query 错误均失败关闭。

hop-apply --boot 在 gate 后读取已提交配置，不进入 generic Recover；有跳跃则应用自有规则，无跳跃则 ClearHop 清理自有表。启动期间若管理锁忙，只在 /proc/locks 的真实锁文件设备/inode、内核持锁 OwnerPID 与未提交 journal 的 activation OwnerPID 一致时跳过 gate/boot hop 的重复工作。此时主 Apply/回滚已直接完成 Hop，正在有意激活服务；普通忙锁、无标记或所有者不匹配均不能绕过。恢复查询使用 running 快照，避免激活期间误读旧 applied。

这些机制已接线，模板和替身检查不能证明真实 init 调度、服务恢复或无人干预重启；具体故障点及双向 self/WS/hop ↔ external-only 切换规程见 ACCEPTANCE.md，最终接线由主线终审。

## 证书与备份生命周期

证书域名按启用节点合并：self REALITY 与 HY2 使用 Domain，WS 使用 Host，去重。external REALITY-only 无本地证书或站点需求。files 模式验证已有证书；Cloudflare 模式使用显式 Token 或受限 Etc/cloudflare-token 文件。仅当证书覆盖 SAN、key 匹配且余期大于 30 天才复用，renew 不能只看日期。

Cloudflare 首次授权由 `configure` 或 `cf login` 编排，采用隐藏终端输入或有界私密文件。GET 检查最接近的可访问 Zone 和挑战 TXT 读取后才保存；失败保留旧凭据。`cf status/logout` 共用管理锁，遇到未恢复事务先停止，避免与续期、配置回滚冲突；登录不启动服务，退出仅移除本机 Token。写权限由真正 DNS01 创建 TXT 时确认。详见 [Cloudflare 授权流程](CLOUDFLARE.md)。

DNS-01 保留 account，只清理本次创建的 TXT。签发/替换失败保留旧有效证书对；web 热载入与核心证书刷新是不同路径，均须验收。systemd 定时器或 OpenRC periodic 执行 Self renew，web 内不另启 ACME 循环。本机 Cloudflare/ACME 只有 mock 证据，没有真实 Token、生产 DNS 变更、真实签发或续期证明。

备份来自 applied 快照，拒绝手改未提交状态混入。scrypt 派生密钥、AES-GCM 认证加密；读取有界且先认证再恢复。RestoreAssets 仅接受新安装目的地，拒绝越界/重复/超限/符号链接资产。主事务安装并变更 server 地址，保留 UUID、密码、REALITY 密钥及站点；默认不含 Token，需要时由恢复入口显式提供。DNS 和云安全组不自动迁移。

## 验证证据与边界

模型/生成/事务/备份/CLI 测试使用临时目录与 Services/Runner 替身，不执行真实 systemctl、rc-service、nft 或安装。便携核心实验显式使用 VPSKIT_SING_BOX/VPSKIT_MIHOMO，全部绑定 loopback；先检查原样生产配置，再在运行副本调整监听、私网路由和临时测试信任。WS/self 走真实 Go web 实现。

2026-12-03 Windows amd64 修正后连续三轮 sing-box 四协议、Mihomo 三协议 actual 全部 PASS；HY2 wrong-ca 与 wrong-name 两项负向检查也三轮 PASS。证据与原因见 evidence/MIHOMO-LAB.md；原 mihomo-interop.jsonl 保留作历史诊断，不作为当前失败结论。Mihomo 使用独立 DIRECT echo 等待转发引擎就绪，待测协议请求不重试掩盖失败。

测试用临时根证书 DER SHA256 fingerprint 建立 WS/HY2 信任，区别于浏览器 client-fingerprint；Mihomo 原生验证器继续检查签名、链、有效期和 DNSName。未启用 skip-cert-verify，未安装系统 CA，测试 pin 不进入生产导出。生产公共/系统 CA 链仍须实际证书验收。

Linux 安装、systemd/OpenRC 启动恢复、Unix 权限、内核 nft/BBR、真实 Cloudflare/ACME、CDN、公网 UDP、长期运行及跨 VPS 迁移仍未验证。linux/amd64、linux/arm64 交叉编译仅证明构建。完整 Linux 六组合矩阵和执行规程保留在 ACCEPTANCE.md。最终全变量回归使用更新后的 Windows CLI，evidence/release-021.jsonl 记录 11 包 PASS、522 个 test PASS 事件（含 subtests、不含包级 PASS）、4 个 Windows symlink SKIP、0 FAIL；go vet 及 7 项 shell 语法检查退出码均为 0。最终发布统计与哈希见 TEST-REPORT.md 及 PACKAGE-VERIFY.json。
