# GBOX 0.4.1 运维手册

已有部署先运行 `vpskit version`，检查 `vpskit status` 是否提示未提交的编辑。保留可用的 SSH 会话，创建加密备份，并将备份保存在另一台可信设备上。备份默认排除 Cloudflare Token。恢复前另行准备受限授权。

## 查看服务和资源

菜单 2 或 `vpskit status` 显示服务、已应用的核心版本、端口映射、订阅入口、资源与证书。用 `vpskit status --json` 获取同一份快照。状态查询不会写入管理锁、重放事务或请求外部 API。若 `transaction_pending` 为真，结果可能处于切换中。服务管理器或已应用配置不可读时仍输出可用信息，退出码非零。

- **资源**。Linux 上无需 root 即可运行 `vpskit status --resources`，也可附加 `--json`。独立查询统计根分区，完整面板统计数据目录所在分区。CPU 显示可见逻辑核数和系统 1 分钟平均负载。
- **容器**。系统内存来自 `/proc/meminfo`。`resources.cgroup` 查看运行命令的进程所属组，内存上限取可见层级的最小值，用量读取同一层。组内可能还计入其他进程和缓存。若服务单独分组，应另查其服务限额。JSON 使用字节，`null` 表示无法取得指标或未发现有限上限。Swap 上限为 0 表示禁用。cgroup v1 只读常见挂载位置的 CPU 和内存。
- **证书**。`renewal_due` 表示进入 30 天续期窗口。Cloudflare 模式会检查 systemd 定时器或 OpenRC 每日任务及 crond。调度正常不能证明上次续期成功。文件模式需手工更新。
- **授权**。`cloudflare_file=present` 只说明本地文件的类型、大小与权限检查通过。需要联网核实授权时，单独运行 `vpskit cf check`。面板不展示订阅令牌和节点凭据。输出包含域名与端口，公开前请脱敏。

## 从 0.2.4 或候选版升级

v0.2.4 没有 `update` 子命令。无论当前运行的是旧版还是候选版，都可在目标机器上核验并解压发行包，进入 **0.4.1 发行目录**执行以下命令。预览只读取版本与现有配置。

```sh
vpskit backup /root/gbox-before-041.backup
sh ./install.sh update local
sh ./install.sh update local --yes
vpskit version
vpskit doctor
```

`local` 用发行包里的管理器更新自身及服务定义，保留核心版本。要同时升级核心，可在同一次操作中追加 `--core-version 1.14.9`。若已单独校验了核心二进制，还可以指定 `--core-file /root/sing-box`。程序会以 root 执行该文件检查版本，只应使用可信来源。DNS、证书和外部目标检查仍可能需要网络。

如果从源码构建，在仓库根目录运行 `sh scripts/release.sh v0.4.1`，从 `dist/` 取得安装包。GitHub 上的 `bootstrap.sh` 只读取已发布版本。要安装 `stable` 构建，请选用 GitHub Release 中的双架构安装包。

## 识别管理器构建

运行 `vpskit version --json` 查看构建渠道、Git 提交、架构和测试用的核心版本。已部署的核心版本见 `vpskit status`。普通源码构建默认是 `preview`，未嵌入提交时显示 `unknown`。旧版管理器在更新预览中标为 `legacy`。

- 线上只读取稳定发行版。若本地版本高于稳定版，保留现有管理器。若版本相同，预览版和旧构建可切换到稳定版。远端构建提交在下载和校验完成前显示 `pending`。
- 同版本稳定版默认跳过。需要重新安装当前版本时，先运行 `vpskit update manager --reinstall`，核对版本后再加 `--yes`。这个选项只重装管理器，不允许降级。安装本地包时，构建信息相同会继续比对文件，同内容可跳过。
- `node`、`domain set` 和 `subscription` 的 `--dry-run` 返回 JSON。`plan.scope` 的取值为 `unchanged`、`subscription`、`exports` 或 `activate`。查看 `restart_services`、`refresh_exports` 与 `check_certificate` 即可判断影响。单独执行 `apply` 和导入证书文件仍会完整激活。

## 更新管理器和核心

| 操作 | 预览命令 | 范围 |
| --- | --- | --- |
| 查看可用版本 | `vpskit update check` | 查询两个仓库的稳定发行版本 |
| 管理器 | `vpskit update manager` | GBOX、服务定义与配置检查 |
| 核心 | `vpskit update core` | sing-box 1.x 稳定版 |
| 整体 | `vpskit update all` | 同一次应用中更新两个组件 |
| Linux 内核 | `vpskit kernel update` | 发行版已安装的内核系列，独立操作 |

除 `check` 外，追加 `--yes` 才会执行更新。菜单 17 会先显示目标版本。也可指定 `--manager-version 0.4.1` 或 `--core-version 1.14.9` 固定版本。`update` 拒绝降级。旧命令 `upgrade VERSION` 保留为显式切换核心版本的入口，执行前应自行确认目标版本。

- **校验和激活**。管理器只从 GBOX 和 SagerNet/sing-box 的官方发行包获取对应架构二进制，核对标签、资产地址、长度和 GitHub 提供的 SHA-256。网络限流、缺少摘要或校验失败会停止。摘要和文件来自同一发布渠道，不能独立验证发行人身份。
- **失败处理**。应用事务覆盖管理器、核心、服务定义、配置、导出和证书。下载新管理器时先启动经过核验的候选程序，由它运行 `update local`。候选服务端和客户端配置均须通过核心检查，服务启动并通过健康检查后提交。发现未完成的事务时执行 `vpskit recover`，再运行 `vpskit status` 和 `vpskit doctor`。保留失败现场，勿手工删除事务目录。
- **状态兼容**。新建配置默认采用 1.14.9，原 1.14.7 配置继续可用。旧管理器不能读取所有新字段。需要降回旧版本时使用升级前的管理器、核心与相应备份，在干净的目标机上按恢复流程验证。

## 在线订阅

菜单 16 管理订阅，默认关闭。以下命令只在最后一步显示带访问令牌的链接，请在私密终端运行。

```sh
vpskit subscription enable --domain sub.example.com --port 18443 --interval-hours 12 --dry-run
vpskit subscription enable --domain sub.example.com --port 18443 --interval-hours 12
vpskit subscription status
vpskit subscription show
```

独立端口可追加 `--external-port 28443` 指定公网映射。共用入口用 `--port 0`，`--domain=` 恢复域名继承。刷新提示为 1–168 小时，默认 6 小时。`subscription rotate` 使原链接失效，节点凭据保持不变。`subscription disable` 关闭在线订阅。客户端格式差异及 TLS 条件见 [订阅文档](SUBSCRIPTIONS.md)。

## 节点与 HY2 跳跃

菜单 14 可单独调整协议。确认预览后去掉 `--dry-run` 应用。`--config node.json --out candidate.json` 可生成离线候选文件，原文件与已存在的目标文件均不会被覆盖。

```sh
vpskit node hy2 --hop 20000-20100,22000-22050 --hop-seconds 30 --obfs salamander --dry-run
vpskit node hy2 --hop= --obfs none --dry-run
vpskit node ws --host ws.example.com --path /entry --cdn=true --dry-run
vpskit node reality --target self --fingerprint chrome --dry-run
vpskit node anytls --target inherit --dry-run
```

- **跳跃**。每段用 `起点-终点`，按升序排列，不能重叠。单端口写为 `22000-22000`。允许 1024–65535、最多 32 段、合计不超过 4096 个端口，间隔 5–600 秒。已有基础端口的异端口 NAT 与跳跃互斥。需确认提供商支持 UDP 范围原端口映射。导出 URI 的 `mport` 不能保证所有客户端保留间隔，优先导入对应的完整配置。
- **WS**。使用 CDN 时，核对域名、监听及公网端口。路径变更预览只显示是否改变。自定义路径避免使用 `/sub/` 前缀。
- **REALITY**。`--target inherit` 恢复全局策略。`--target external` 同时要求 `--sni DOMAIN`，可另设 `--target-server HOST`、`--target-port PORT`。目标地址默认取 SNI，端口默认 443。

## 域名、CA 与 Cloudflare

使用菜单 18 预览变更。`domain check` 只查询当前配置的域名并对照节点地址，不创建 DNS 记录。`certificate-only` 表示域名只用于证书验证，`check-origin` 提示核对直连解析，`cdn` 表示 CDN 地址。DNS 查询结果只代表当前解析器的视角。

```sh
vpskit domain show
vpskit domain check
vpskit domain set --domain origin.example.com --ws-domain ws.example.com --dry-run
vpskit cf check --domain origin.example.com --token-file /root/cf-token
vpskit cf login --domain origin.example.com --token-file /root/cf-token
vpskit cf status
vpskit cert status
```

- `domain set` 可分别修改 `--server`、`--domain`、`--ws-domain`、`--sub-domain`、`--email` 和 `--certificate-mode`。显式绑定的 WS 和订阅域名独立保存。需要一起更改时，在同一命令中列出所有目标。调整地址后核对 DNS、NAT、入站策略，并检查客户端订阅地址。
- Cloudflare 使用限定 Zone 的 API Token，授予 Zone Read 和 DNS Edit。凭据文件权限设为 `0600`。`cf check` 只读且不保存，`cf login` 成功后私密保存。读检查不能证明 DNS Edit 有效，实际签发时才写入和清理本次 DNS-01 TXT。授权细节见 [Cloudflare 文档](CLOUDFLARE.md)。
- 导入 HY2 私有 CA 时只提供一张自签根证书的公有 PEM，不能含私钥。服务端链需包含叶证书及必要的中间证书。`cert check` 校验私钥匹配、有效期、用途、名称及配置中指定的 HY2 根信任。`--system-trust` 额外要求系统 CA 信任全部证书域名。私有根不会自动写入客户端的操作系统或 HTTPS 订阅下载器。

```sh
vpskit domain set --config node.json --out files.json --certificate-mode files --hy2-ca-file root-ca.pem
vpskit cert check --config files.json --chain-file fullchain.pem --key-file privkey.pem
vpskit apply --config files.json --chain-file fullchain.pem --key-file privkey.pem
```

切回自动签发时使用 `domain set --certificate-mode cloudflare --clear-hy2-ca --email admin@example.com --dry-run`。核对授权、系统 CA 证书包和域名后应用。Cloudflare 模式按系统信任库判断旧证书能否复用，有效期剩余 30 天及以内会触发续期。`files` 模式需自行更新证书。

## BBR 与 Linux 内核

`vpskit bbr status` 展示 TCP 拥塞算法、默认队列、BBR 可用性和是否保存原值。部分 LXC 环境只开放 TCP 参数。`bbr status` 将无法读取的队列或算法标为「未知」，仍显示其余可读项。无法读取原始队列或拥塞算法时，GBOX 不写入设置。`bbr on` 保存首次原值并设置 `fq` 与 `bbr`。`bbr off` 还原原值。两种操作都会回读验证，失败时尝试恢复操作前状态。HY2 使用 QUIC，BBR 不控制其拥塞算法。

`vpskit kernel status` 显示运行内核和匹配的软件包。`kernel update` 用本地软件源索引模拟。`kernel update --yes` 刷新索引并通过 APT 或 APK 更新匹配的内核包及其依赖，实际包版本可能随索引刷新变化。操作前检查 `/boot` 空间、备份和远程控制台。软件包变更由系统包管理器负责，超出 GBOX 配置回滚范围。程序不自动重启。人工重启后再次检查 `kernel status`、`bbr status` 和 `doctor`。

遇到 LXC、WSL、检测到的容器、未知内核系列或多个候选包时停止更新。Debian/Ubuntu 仅匹配已安装的常用 `linux-image-*` 元包，Alpine 仅匹配 `linux-lts`、`linux-virt`、`linux-edge`。自定义内核与未匹配的 HWE 系列按发行版文档维护。

## 实现参考

| 项目与固定提交 | 参考内容 | GBOX 的实现 |
| --- | --- | --- |
| [233boy/sing-box](https://github.com/233boy/sing-box/tree/6082f1bf70ed4550a5fbd5c9fe147ba5228189d5) | 将脚本与核心更新拆开 | 独立预览、固定版本与整体更新 |
| [byJoey/dun](https://github.com/byJoey/dun/tree/b59a86cc4d8b4173872b33688f120541df5bdd25) | 订阅交付、域名与证书联动 | 按已提交状态渲染，显式显示链接，切换证书前验证 |
| [Breeeezever/AgroSB](https://github.com/Breeeezever/AgroSB/tree/773397016db5b8469df4668895160c6b11f583c0) | 协议单项修改、端口跳跃和客户端导出 | 共用范围解析器、离线候选、应用失败回滚 |
