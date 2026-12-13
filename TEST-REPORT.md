# GBOX 0.4.1 候选版验收 — 2026-12-13

Windows amd64 与 Ubuntu 24.04 WSL2 amd64 各 14 个 Go 包通过，两个目标的 `go vet` 均通过。Go 1.27.4，关闭 CGO，交叉构建 Linux amd64 和 arm64。arm64 只验证编译和文件架构。

Linux 常规测试通过 239 个顶层用例，含子测试共 732 个 PASS 事件，无失败。单独需要内存硬限制的测试在常规批次跳过，下表两档均独立执行成功。启用了真实用户级 systemd 依赖切换，sing-box 1.14.9 与 Mihomo 1.19.34 回环覆盖普通映射、NAT、私有 CA 和多段端口。4 份脚本语法检查和 6 个离线安装器用例通过。

| cgroup v2 内存硬上限 | 导入后峰值 RSS | 未改动恢复后 | 已改动恢复后 | OOM 终止 |
| --- | ---: | ---: | ---: | ---: |
| 128 MiB | 9,492 KiB | 10,420 KiB | 10,616 KiB | 0 |
| 256 MiB | 9,360 KiB | 10,256 KiB | 10,552 KiB | 0 |

每档在新用户级 systemd 单元中禁用 Swap，读取内核报告的限制，导入 93,037,392 字节核心，校验内容和文件替换行为。各列是同一测试进程在不同阶段的累计 `VmHWM`，未统计子进程及组内全部缓存。复测需要支持 cgroup v2 的用户级 systemd 和已验证的本地核心。

```sh
VPSKIT_SING_BOX=/absolute/path/to/sing-box sh scripts/test-low-memory.sh
```

诊断面板用模拟服务及临时配置验证了待恢复事务、凭据隐藏和内核指标部分缺失。未对生产 VPS 执行故障注入、内核变更、DNS 写入或公网证书签发。以下保留早期版本的验收记录。

# GBOX 0.3.0 候选版验收 — 2026-12-13

| 检查 | 环境 | 结果 |
| --- | --- | --- |
| 全量 Go 测试 | Windows amd64，启用本地 CLI | 11 个包通过 |
| 真实核心回环与全量测试 | Ubuntu 24.04 WSL2 amd64，sing-box 1.14.9，Mihomo 1.19.34 | 11 包，685 个 PASS 事件（含子测试），1 项跳过，0 失败 |
| 构建与静态检查 | Go 1.27.4，CGO 关闭 | Linux amd64/arm64 交叉构建通过。Windows 和 Linux amd64 的 go vet 通过 |
| 安装入口 | WSL2，临时目录模拟下载 | 3 个 Shell 文件语法通过，6 项安装器测试通过 |

[按包统计](evidence/operations-20261213.json)包含真实核心的直连、NAT、私有 CA、错误名称和错误 CA 拒绝、多段 HY2 以及私网目的地策略。多段跳跃用回环 UDP 转发验证客户端解析及连接，未计时验证每次端口切换。WSL 未启用真实用户级 systemd 调度测试。

以上测试对升级失败回滚、Cloudflare、ACME、内核包和 BBR 使用临时目录、模拟服务或注入命令。BBR 覆盖 LXC 隐藏队列参数、算法列表不可读、无可用算法、所有参数均不可读与异常值等情况。这些本地测试未改动生产 DNS、系统软件包或重启系统。未发布 0.3.0。历史版本实机验收单独列在下文。

# NAT 支持开发分支验收 — 2026-12-10

本轮在 v0.2.4 基础上新增独立公网端口，尚未发布。配置见 [docs/NAT.md](docs/NAT.md)，统计及日志 SHA256 见 [evidence/nat-20261210.json](evidence/nat-20261210.json)。

| 检查 | 结果 |
| --- | --- |
| Windows amd64 全量，CLI 与双核心启用 | 11 包通过；610 个测试 PASS 事件、5 个符号链接权限 SKIP、0 FAIL；按包串行运行 |
| Ubuntu 24.04 WSL2 amd64 全量，CLI 与双核心启用 | 11 包通过；613 个测试 PASS 事件、0 SKIP、0 FAIL；交叉编译测试二进制后在 Linux 执行 |
| NAT 真实核心回环 | sing-box 四协议与 Mihomo 三协议经 TCP/UDP 本地转发连通，外部端口与监听端口不同；HY2 错误 CA/域名拒绝通过 |
| NAT 功能回归 | 旧 schema、保存/读取、两侧冲突、IPv4/IPv6 导出、离线候选、预览脱敏、映射取消、DNS 回环与向导保留设置通过 |
| 静态检查与构建 | go vet、gofmt、git diff --check、Linux amd64/arm64 构建通过 |

Windows 第一次默认并行全量运行中，原有指纹兼容测试的 sing-box/Mihomo 首次 chrome 进程启动超时；客户端包单独重跑和按包串行全量均通过。保留第一次失败的统计及日志摘要，不将其隐藏为首次通过。

PASS 事件含子测试。Linux 用户级 systemd 用例已开启；不是 root VPS 或 OpenRC 验收。本地未执行 race，须由对应提交的 CI 追加。未操作目标 VPS 的业务部署或防火墙；未验证服务商 NAT、公网客户端、真实 ACME/CDN、整机重启或资源稳定性。

---

# GBOX 0.2.4 验收报告

2026-12-04，修复自动续期丢失编辑、Mihomo 节点保留名冲突、事务日志写读上限不一致及证书热加载校验缺口。

| 检查 | 结果 |
| --- | --- |
| Windows amd64 全量，CLI 与双核心启用 | 11 包通过；572 个测试 PASS 事件、5 个符号链接权限 SKIP、0 FAIL |
| Ubuntu 24.04 WSL2 amd64 全量，CLI 与双核心启用 | 11 包通过；575 个测试 PASS 事件、0 SKIP、0 FAIL |
| 新增回归 | 续期成功/回滚保留编辑、启动恢复保留不完整草稿、拒绝维护模式改变部署、保留名拒绝、超限日志保持旧记录、TLS 扩展正反向对照通过 |
| 真实协议与系统调度 | sing-box 四协议、Mihomo 三协议、HY2 错误 CA/域名拒绝、私网 TCP/UDP 路由、用户级 systemd 用例通过 |
| 静态检查与构建 | go vet、git diff --check、Linux amd64/arm64 构建通过 |

PASS 事件含子测试。本地全量验证在版本号从 0.2.3 更新为 0.2.4 前执行，修复代码保持一致；版本更新后的 CLI 入口另行验证。日志摘要与复现证据见 [evidence/review-deep-20261204.json](evidence/review-deep-20261204.json)，问题详情见 [深入审阅报告](docs/REVIEW-DEEP-20261204.md)。

本地没有原生 Linux Go/GCC 工具链，未执行 race。GitHub CI 与 Release 均对最终提交执行真实双核心回环和 `go test -race -count=1 ./...`，并检查安装归档及双架构构建；结果见 [v0.2.4 Actions](https://github.com/Breeeezever/GBOX/actions?query=branch%3Av0.2.4)，不以旧版本 CI 代替。

仍未验收真实 root VPS 安装/整机重启、OpenRC 调度、arm64 执行、生产 Cloudflare/ACME、nft/BBR、CDN、公网和跨机恢复。

---

# GBOX 0.2.3 历史验收报告

2026-12-04，新增单节点操作与私网域名路由修复后的完整回归：

| 检查 | 结果 |
| --- | --- |
| Windows amd64，CLI 与双核心启用 | 11 包通过；554 个 PASS 事件、5 个符号链接权限 SKIP、0 FAIL |
| Ubuntu 24.04 WSL2 amd64，CLI 与双核心启用 | 11 包通过；560 个 PASS 事件、0 SKIP、0 FAIL |
| 真实 sing-box 1.14.7 私网策略 | TCP IPv4、域名、IPv4 映射地址及 UDP IPv4/域名，允许访问对照与生产规则拒绝均通过 |
| 真实协议回环 | sing-box 四协议与 Mihomo 三协议通过，HY2 错误 CA/域名拒绝通过 |
| 单节点管理 | CLI 离线预览/候选、拒绝覆盖、启停保留凭据、端口/导出/跳跃联动、拒绝端口冲突与最后节点停用、拒绝丢失待应用编辑均通过 |
| systemd 用户级 | 实际依赖切换和启动限速恢复通过；使用临时脚本进程 |
| 静态检查与归档入口 | go vet、git diff --check 通过；5 个离线 bootstrap unittest 方法通过，含非法归档子案例 |

PASS 事件包含子测试。Windows 的 5 个符号链接权限跳过项在 Linux 执行通过。原始日志摘要见 [evidence/review-023.json](evidence/review-023.json)。源码对照及本轮实际阅读范围见 [docs/REVIEW-023.md](docs/REVIEW-023.md)。Go race 检查由 CI/Release 在 Ubuntu 执行，结果以对应提交的 Actions 为准，本地交叉构建测试不包含 race。

私网回归使用生产 route/outbound、本地固定 DNS 替身与 SOCKS 入口，避免外部 DNS 的可用性影响结果；不代表所有 DNS/IPv6 网络均完成验收。协议握手由独立四协议回环覆盖。

仍未验收真实目标 VPS root 安装/重启、OpenRC 调度、arm64 执行、生产 Cloudflare/ACME、nft/BBR、CDN、公网与跨机恢复。现有部署需用新版 apply/configure 重新生成配置才能得到路由修复。

---

# GBOX 0.2.2 历史验收报告

2026-12-04，本轮深入复核后的本地执行结果：

| 检查 | 结果 |
| --- | --- |
| Windows amd64 全量测试，CLI 与双核心均启用 | 11 包通过，531 个 PASS 事件，5 个符号链接权限相关 SKIP，0 FAIL |
| Ubuntu 24.04 WSL2 amd64 全量测试，CLI 与双核心均启用 | 11 包通过，537 个 PASS 事件，0 SKIP，0 FAIL |
| 两个平台的真实协议回环 | sing-box 四协议、Mihomo 三协议均通过；HY2 错误 CA/域名被拒绝 |
| 真实 systemd 用户级调度 | self → external-only → self 通过；使用临时脚本进程，验证依赖/条件和启动频率限制恢复 |
| 最后新增的保留配置重装分支 | Windows CLI 包单独重跑通过；完整最终提交另由 GitHub CI 检查 |
| 安装入口离线集成 | 5 个 unittest 方法通过，含 3 类非法归档子案例；真实 GNU tar，无远端请求或系统安装 |
| 静态检查 | go vet 通过，git diff --check 通过 |

PASS 事件包含子测试，不代表独立功能数量。Windows 的 5 个符号链接跳过项均在 Linux 实际执行通过。摘要及原始日志 SHA256 见 [evidence/review-022.json](evidence/review-022.json)；云端结果以对应提交的 Actions 为准。测试不在 Windows 安装系统服务，不修改防火墙或生产 DNS。

**仍未验收：目标 VPS root 安装与整机重启、OpenRC、arm64 运行、生产 Cloudflare/ACME、nft/BBR、CDN、公网 TCP/UDP 及跨机恢复。** Linux 回环及用户级 systemd 测试不等于完成这些项目。具体规程见 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)，本轮参考比较与修复说明见 [docs/REVIEW-022.md](docs/REVIEW-022.md)。

---

# 0.2.1 历史验收记录

公开仓库附带的是证据副本；个人临时目录前缀已脱敏，原始记录与公开副本的哈希关系见 evidence/PUBLICATION.md。本报告的历史验收不包含后加的 GitHub 发布和下载入口，新增检查另见 docs/PUBLISHING.md。

日期：2026-12-03，Windows amd64。本版已完成代码修复及本机可执行验收；Linux VPS 上的系统管理、公网连接与真实 Cloudflare/ACME 验收仍未执行。旧 Python 0.1.0 与 Go 0.2.0 候选包保留。

## 已执行的最终检查

| 检查 | 结果及证据范围 |
|---|---|
| 全模块测试，CLI、sing-box、Mihomo 全部开启 | 11 包通过，522 个测试 PASS 事件、4 SKIP、0 FAIL；PASS 含子测试，不是 522 个独立功能。原始记录 evidence/release-021.jsonl |
| sing-box 1.14.7 真实回环 | VLESS REALITY Vision、AnyTLS REALITY、WS TLS、HY2，4/4 通过 |
| Mihomo 1.19.34 真实回环 | REALITY Vision、WS TLS、HY2，3/3 通过；与 sing-box 四协议一起连续三轮通过，随后最终全套再通过 |
| HY2 证书反向验证 | 错误根 CA 指纹及错误 SNI 分别被拒绝；三轮及最终全套通过 |
| 自建 TLS 回落、WS 反代 | 证书验证开启，TLS1.3+h2 协商；WS 经过本次 Go web 实现到 sing-box 内部 WS |
| 指纹及可选 HY2 字段 | chrome/firefox/safari/ios/android/edge/randomized；sing-box 完整配置和 outbounds 共14次 check、Mihomo 共7次 -t。同时带跳跃间隔及 salamander；不是所有指纹握手或内核跳跃实测 |
| 配置和 CLI | 15 个协议启用组合、端口冲突、私钥导出边界；version/init/validate/render；交互回车保留自定义端口、跳跃范围及密码，布尔输入重试 |
| 应用和文件事务 | 七个失败位置注入；恢复上次 applied、核心、管理程序、服务文件、证书、导出、站点；服务使用替身 |
| boot 任务图 | systemd/OpenRC 固定 core→web/hop 依赖、恢复后 guard；提交前后中断、首次激活及回滚授权、禁止 gate 同步启动服务。测试冻结候选启动任务图验证恢复，未运行真实 init |
| 备份迁移 | AES-GCM+scrypt；错误密码、篡改、越界及未提交状态拒绝；新地址与原凭据/ACME 账户保留，默认排除 Token |
| 证书 | 本地模拟完整 ACME 注册、双域名 DNS01、订单、CSR、下载激活、账户复用、续期/复用、清理失败保留旧证书；异常 EKU 和关键扩展校验 |
| 代码检查 | go vet ./... 退出0；evidence/vet-021.log 为空表示无诊断 |
| Shell 语法 | install.sh 和重新生成的6份 OpenRC/periodic 脚本逐项 bash -n 退出0；没有执行服务 |
| 发布构建 | CGO_ENABLED=0，linux/amd64、linux/arm64；归档、内部清单、源代码包和 ELF 检查见外层 PACKAGE-VERIFY.json |

4 个 SKIP 全部由于 Windows 符号链接权限不足：web 的1项与 backup 的3项。没有把 Mihomo 测试改成 SKIP。没有执行 race 检测器。

## 上一候选版问题的处理

Mihomo 原失败记录仍保留在 evidence/mihomo-interop.jsonl，属于历史失败。现已确定两个测试问题：TCP 监听早于转发引擎就绪；HY2 解析时保存 CA 池，而自定义 CA 在后续 ApplyConfig 重置池后加载。现在独立 DIRECT echo 等待转发就绪，协议请求仍只尝试一次；临时私有根采用原生根指纹校验，继续验证链、签名、有效期和域名，并有上述负向测试。生产导出不带测试 pin，也没有关闭 TLS 验证。上游依据及细节见 evidence/MIHOMO-LAB.md；连续三轮原始记录见 evidence/mihomo-fixed-three-runs.log。

boot 问题通过固定依赖图解决：核心始终拉入 web/hop 任务，在恢复 gate 之后读取恢复的 running-state 决定是否需要 web；hop 从提交状态应用或清理自有规则。激活时只有 /proc/locks 核实的内核持锁 PID 与未提交事务激活 owner 一致，才允许 init 子任务跳过争锁；主流程此前直接应用规则。恢复 gate 不递归同步启动服务。真实内核锁、init 和断电仍需 Linux 验收。

交互设置修复了 external 目标端口和 HY2 跳跃范围被回车重置的问题；添加内部端口调整、混淆密码文件和恢复 Token 路径；布尔回答只接受明确的中英文是/否。

## 真实环境尚未执行

- Debian/Ubuntu/Alpine × amd64/arm64 六个实机组合，实际安装、重启、进程守护、断电恢复及卸载。当前没有可用 Docker；WSL 查询被系统拒绝，未冒充 Linux 执行证据。
- 实际 Cloudflare DNS、公共 ACME 签发及调度续期、官方 Linux 核心网络下载、nft 跳跃和重启持久性、BBR 原值恢复。
- 公网 IPv6、CDN、远端客户端、长连接/持续下载、UDP 应用及跨 VPS 迁移。

这些是需要目标机器、域名或凭据的外部验收项；本机自动测试没有未解决 FAIL。完整需求矩阵及实机操作规程见 docs/ACCEPTANCE.md。

## 本机变化及复现

管理程序采用 Go，Shell 仅作发行入口；运行时不需要 Python 或 Go 编译器。本机只在工作目录保存便携工具链、缓存及临时核心。没有注册本机服务、修改系统 PATH、防火墙、BBR 或公网监听。所有真实核心测试仅绑定127.0.0.1；结束后子进程 Kill/Wait、web 取消并等待、HTTP echo 关闭，最终进程核查无残留。没有向 Windows 安装测试 CA。

工具链：go1.27.4 windows/amd64；SDK ZIP SHA256：178ab98950ac69ab25069307dc6ade79f3816e414cce95b4da166a115cde1e7e。验收核心：

- sing-box 1.14.7：314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3
- Mihomo 1.19.34：5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147

依赖由 go.mod/go.sum 固定。首轮使用6个并行子代理并复用处理其他任务，环境并发上限为6，没有宣称8个同时运行。

在已有工具链/依赖与本机核心的源码目录复现：设置 VPSKIT_TEST_BINARY、VPSKIT_SING_BOX、VPSKIT_MIHOMO 为对应二进制绝对路径，再执行 go test -count=1 -json ./... 和 go vet ./...。未提供核心变量时相应用例会明确跳过，不可据此声称互通通过。
