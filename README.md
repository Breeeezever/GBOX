# GBOX

GBOX 是面向个人 Linux VPS 的 sing-box 部署管理器。使用 `vpskit` 命令管理节点、证书、订阅和更新。保留已有的 `/etc/vpskit` 配置、服务名和备份格式。

[**GBOX v0.4.1**](https://github.com/Breeeezever/GBOX/releases/tag/v0.4.1) 支持 NAT 端口映射、HTTPS 订阅和分组件更新。`vpskit status` 可查看服务、证书、端口和容器资源。新建配置默认使用 sing-box 1.14.9，已有 1.14.7 配置仍可使用。

[运维和升级手册](docs/OPERATIONS.md) · [订阅](docs/SUBSCRIPTIONS.md) · [Cloudflare](docs/CLOUDFLARE.md) · [验证范围](TEST-REPORT.md) · [更新记录](CHANGELOG.md)

| 任务 | 入口 | 操作说明 |
| --- | --- | --- |
| 安装或迁移 | `sh ./install.sh` | 从旧版升级先在新版发行目录运行 `sh ./install.sh update local` 预览 |
| 运行状态 | `vpskit status --json` | 菜单 2 查看服务、证书、BBR 及资源，`status --resources` 可单独检查容器限额 |
| 协议细调 | `vpskit node` | 菜单 14 支持节点、跳跃、WS、REALITY 和 NAT |
| 订阅链接 | `vpskit subscription status` | 默认关闭，菜单 16 启用，`subscription show` 显示私密链接 |
| 整体更新 | `vpskit update all` | 菜单 17 先预览，追加 `--yes` 才应用 |
| 域名与授权 | `vpskit domain show` | 菜单 15 管理授权，18 管理域名，19 检查证书 |
| 网络与系统 | `vpskit bbr status`、`vpskit kernel status` | 菜单 7 管理 BBR，20 单独处理 Linux 内核 |

## 能做什么

- VLESS + REALITY + Vision、AnyTLS + REALITY、VLESS WebSocket + TLS，以及 Hysteria2。
- REALITY 可使用自己的 TLS 站点或外部 TLS 目标；reality、anytls 节点可分别覆盖目标与客户端指纹。
- WS 可选 Cloudflare CDN；HY2 可选 UDP 跳跃、salamander 混淆。IPv6 默认关闭。
- 支持 NAT 独立公网端口：本机监听、客户端导出及两侧冲突检查分别处理，配置与限制见 [docs/NAT.md](docs/NAT.md)。
- 三协议 NAT 的域名 DNS01、私有 CA 及证书模式切换见 [docs/THREE-PROTOCOL.md](docs/THREE-PROTOCOL.md)；HY2 证书域名可以与客户端连接 IP 分开。
- 生成 sing-box 完整客户端配置、独立 outbounds、Mihomo YAML 和可分享 URI。AnyTLS + REALITY 仅提供 sing-box JSON，不向 Mihomo 或 URI 输出不兼容条目。
- 交互配置、应用与恢复事务、显式核心升级、凭据轮换、加密备份与新机恢复、续期调度和 BBR 控制。

HTTPS 订阅使用独立随机令牌和已提交配置。`subscription show` 仅列出当前有可用节点的格式。请私密保存链接。静态网站目录 `/var/lib/vpskit/site` 不承载凭据。

仅启用 AnyTLS + REALITY 时，Mihomo 导出会明确使用 REJECT，避免静默直连；请导入 sing-box JSON。VLESS 采用官方 sing-box 的 REALITY + Vision，不包含 Xray 的 VLESS Encryption 字段。

## 只部署双协议

在解压后的发行目录生成配置，替换示例地址、域名和邮箱：

~~~sh
./vpskit-linux-amd64 init --out node.json --server 203.0.113.10 \
  --domain origin.example.com --only reality,anytls --email admin@example.com
./vpskit-linux-amd64 validate --config node.json
sh ./install.sh install --config node.json --token-file /root/cloudflare-token
~~~

默认使用自己的域名与本机 TLS 站点，TCP 端口为 443 和 9443。若选择外部 REALITY 目标，在 init 时增加 `--external-sni target.example.net`，换成从目标 VPS 验证通过的 TLS 1.3/h2 域名；双协议 external-only 不申请本地证书，也不需要 Token。已有证书可通过 `--certificate-mode files` 生成配置，再在安装时传入 `--chain-file` / `--key-file`。

## 平台、网络与证书

实际系统管理只支持 root 下的 Linux Debian / Ubuntu / Alpine，且必须运行 systemd 或 OpenRC。本地发行包仅提供 amd64、arm64 两种 Linux 二进制，以 CGO_ENABLED=0 构建。普通容器、没有相应 init 的环境以及 Windows/macOS 系统安装均不支持。init、validate、render 可在自行构建的本机版本上离线运行。

目标机需要系统 CA 证书。安装入口还需 sh、sha256sum、awk 等基础工具；systemd 需 systemctl；OpenRC 需 rc-service、rc-update、supervise-daemon 和已运行的 crond。HY2 跳跃需 nftables 与相应内核能力。脚本不自动安装系统软件。BBR 是否可用取决于内核；它是单独的显式操作。

端口归属检查需要 iproute2（ss；外部目标回环检查还用到 ip）。BBR 调整 TCP 拥塞控制，不是 HY2/QUIC 的拥塞算法开关。指纹设置写入客户端导出；不改变 VPS 所属网络、IP 归属或提供无法识别的保证。

默认监听如下，TCP 与 UDP 的相同端口可以共存：

| 协议或用途 | 默认地址 / 端口 |
| --- | --- |
| VLESS REALITY | TCP 443 |
| AnyTLS REALITY | TCP 9443 |
| WS TLS 入口 | TCP 8443 |
| WS 内部入口 | 127.0.0.1 TCP 10080 |
| Hysteria2 | UDP 443 |
| self REALITY 站点 | 127.0.0.1 TCP 24443 |

跳跃默认关闭；启用时范围只允许 1024–65535、按升序填写至多 32 段、总计最多 4096 个端口，间隔 5–600 秒。需自行配置 DNS、云安全组及主机入站放行；程序的跳跃规则不等于允许所有流量，也不替代现有防火墙策略。

自己的 REALITY 域名应直接解析到 VPS（DNS only）。使用 CDN 的 WS 应使用另一个子域名，并选择支持的 HTTPS 端口：443、2053、2083、2087、2096、8443。不要把 self REALITY 域名同时设成代理 CDN 域名。外部 REALITY 目标需要有效证书、TLS 1.3 与 h2 支持；离线校验无法确认 DNS 结果和公网可达性。

证书模式有两种：

- cloudflare：DNS01 签发，需有效 ACME 邮箱，以及限定目标 Zone、具备 Zone Read / DNS Edit 的 API Token。首次 `configure` 支持隐藏输入或私密文件导入，通过只读检查后保存并自动复用；也可先执行 `vpskit cf login --config node.json`。保留 `--token-file` 自动化入口，支持 `cf status/logout` 和菜单 15；详见 [Cloudflare 授权与证书自动化](docs/CLOUDFLARE.md)。登录检查不修改 DNS，写权限在实际签发时验证；无需 HTTP01 端口 80。
- files：使用已有完整证书链与匹配私钥，证书须覆盖所有实际使用域名。通过 --chain-file 和 --key-file 传入。此模式不会自动向 CA 续期，需要自行更换并重新 apply。

systemd 使用续期 timer；OpenRC 使用 daily periodic / crond。renew 在需要时更新证书；不能把创建调度文件视为已经验证重启和续期成功。CLI 目前没有 ACME staging 开关。

当前源码中的 renew 只重用已提交配置，并保留事务开始前已有的 `state.json` 编辑，包括尚未写完的 JSON 草稿。续期成功、失败回滚和启动恢复都不会将这些编辑替换为已应用配置；显式 apply 的原有提交/回滚语义保持不变。

启动链包含独立的恢复步骤，先恢复未提交的文件事务，再启动 web、跳跃和核心。它在启动阶段不递归启动服务，避免恢复单元与核心互相等待；相关顺序仍需实机验收。

## 从 GBOX 安装

源码、安装入口、版本发布与后续更新统一在 Breeeezever/GBOX 维护。下载入口只读取已发布的稳定 Release；未发布的版本号会报错。源码上传不代表完成 Linux 部署验收。

在测试 VPS 上下载并审阅入口，再运行：

~~~sh
curl -fsSL https://raw.githubusercontent.com/Breeeezever/GBOX/main/bootstrap.sh -o gbox-install.sh
sh gbox-install.sh
~~~

bootstrap.sh 从本仓库稳定 Release 下载管理器发行包、检查 SHA256，随后交给本地 install.sh。默认使用最新稳定 Release；可通过 `GBOX_VERSION=0.4.1 sh gbox-install.sh` 固定版本。安装参数会传给管理器，例如 sh gbox-install.sh install --config node.json --token-file /root/cloudflare-token。没有 Release、下载失败或校验不符时停止。需要 curl、GNU tar、系统 CA 及基本 Shell 工具；Alpine 需预先执行 apk add tar，BusyBox tar 不支持此下载入口。脚本不会自动安装系统软件。

也可从 [v0.4.1](https://github.com/Breeeezever/GBOX/releases/tag/v0.4.1) 下载管理器包和同版本 `SHA256SUMS`。在仅可信管理员可写的目录校验并解压。以下命令用于新装。已有部署先备份，按[升级手册](docs/OPERATIONS.md)运行 `sh ./install.sh update local` 预览。

~~~sh
sha256sum -c SHA256SUMS
tar -xzf GBOX-0.4.1-linux-amd64-arm64.tar.gz
cd GBOX-0.4.1
sh ./install.sh
~~~

管理器替换由 Go 应用事务完成。下载入口和同渠道校验清单用于检查完整性，不能独立证明发布者身份；运行前应确认仓库、版本和内容。发行包不含 sing-box 核心，核心及 ACME/Cloudflare 访问由管理器按配置执行。

也可先生成并审阅配置。下面使用文档保留地址和示例域名，执行前换成自己的实际值：

~~~sh
chmod u+x ./vpskit-linux-amd64
./vpskit-linux-amd64 init --out node.json --server 203.0.113.10 --domain origin.example.com --ws-domain ws.example.com --email admin@example.com
./vpskit-linux-amd64 validate --config node.json
./vpskit-linux-amd64 render --config node.json --out ./review
~~~

arm64 机器对应使用 vpskit-linux-arm64。init 拒绝覆盖已有配置；不传 server 时生成留空模板，需补全后再 validate。默认生成四种协议的新凭据；启用 cloudflare 模式时，还需在配置中填写真实 email。render 的输出目录必须为空，生成 server.json、hop.nft 和客户端文件，不会申请证书、下载核心或启动服务。validate 的成功只代表字段与组合检查通过。

文件式证书安装示例：先把配置中的 certificate_mode 改为 files，准备好本地匹配的证书、私钥和指定版本的 sing-box Linux 核心，然后执行：

~~~sh
sh ./install.sh install --config node.json --core-file /root/sing-box --chain-file /root/fullchain.pem --key-file /root/privkey.pem
~~~

DNS01 安装示例（需在配置中填写 ACME 邮箱）：

~~~sh
chmod 600 /root/cloudflare-token
sh ./install.sh install --config node.json --token-file /root/cloudflare-token
~~~

不要把 Token 直接写进命令行参数或截图。--core-file 跳过核心下载，但程序仍会检查版本；外部 REALITY 目标探测、DNS01 等步骤仍可能需要网络，因此不能笼统称为离线系统安装。

## 日常命令与状态

安装后的入口为 /usr/local/bin/vpskit。无参数进入菜单，也可使用下列命令；菜单项目以实际程序为准。

单节点修改可用菜单第 14 项，或先预览再应用：

~~~sh
vpskit node reality --port 4443 --dry-run
# NAT 示例：公网 24430 映射到本机 443；仅生成配置，不创建服务商映射
vpskit node reality --port 443 --external-port 24430 --dry-run
vpskit node reality --port 4443
vpskit node anytls --enabled=false
vpskit node anytls --enabled=true
vpskit node reality --name "我的主节点" --fingerprint firefox
vpskit node hy2 --hop 20000-20100 --hop-seconds 30
vpskit node hy2 --hop=
# 在本机生成独立候选，不修改 VPS；可在 Windows 构建版中执行：
vpskit node reality --port 4443 --config node.json --out candidate.json
vpskit render --config candidate.json --out ./candidate-review
# 审阅后在 VPS 应用：
vpskit apply --config candidate.json
~~~

`--enabled=false` 保留凭据；至少保留一个启用节点。修改停用节点参数时需同次传 `--enabled=true`。`--fingerprint=` 恢复全局指纹，HY2 不使用此选项。`--dry-run` 只检查字段和组合，不测试实际端口、证书或网络；不会自动恢复未完成事务。预览只显示非凭据字段。离线候选含原凭据，使用私有文件保存，且拒绝覆盖已有文件。

节点名称不能使用 `PROXY`、`DIRECT`、`LOCAL`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`，大小写变体也视为保留名，避免与客户端内置代理或生成的分组冲突。

实际修改沿用完整配置事务，联动服务、导出和跳跃规则，失败尝试共同回滚；当前名称/指纹变更也会走激活流程。相同设置不重启。若 `state.json` 有未应用编辑，先处理该编辑，避免单节点操作覆盖它。重新启用 WS/HY2/self REALITY 需要有效证书，可同时传 `--token-file` 或 `--chain-file` 与 `--key-file`。新增端口仍需自己放行云安全组。

服务端通过系统 DNS 在私网规则前解析域名，再拒绝私网目标；已验证的本地 TCP/UDP 回归范围见测试报告。已有部署需运行新版 `apply` 或 `configure` 重新生成并应用配置，单纯下载新二进制不会改变正在运行的路由规则。

~~~text
vpskit version
vpskit configure
vpskit validate --config node.json
vpskit apply --config node.json
vpskit status
vpskit doctor
vpskit logs
vpskit export --out /root/vpskit-export
vpskit renew
vpskit update check
vpskit update core --core-version 1.14.9
vpskit rotate reality
vpskit rotate all
vpskit bbr status
vpskit bbr on
vpskit bbr off
vpskit recover
vpskit uninstall --yes
vpskit uninstall --yes --purge
~~~

rotate 支持 reality、anytls、ws、hy2、all；会更换对应凭据，客户端需要重新导入。upgrade 显式指定核心版本，不能把它当作自动更新管理器。系统管理命令需要 root 和支持的 Linux/init。doctor 主要检查本机服务、证书、核心配置及外部目标，仍需外部设备验证 TCP、UDP、CDN 和跳跃。

/etc/vpskit/state.json 是可编辑状态；/etc/vpskit/applied-state.json 是最后成功应用的快照；server.json 是生成的核心配置。应用过程保存恢复日志和必要快照，失败尝试恢复；recover 用于处理中断事务。恢复是需要 Linux 验收的实现机制，不是任何故障下零中断的保证。客户端导出位于 /var/lib/vpskit/exports，核心位于 /usr/local/lib/vpskit/sing-box。

普通卸载保留配置、证书、导出和网站；--purge 会额外删除工具数据和凭据，执行前另存备份。hop-apply、hop-clear、serve 是服务/维护入口，通常不必手工调用。

## 加密备份、新机恢复与 Python 兼容

~~~sh
vpskit backup /root/vpskit.backup
vpskit backup /root/vpskit-with-token.backup --include-token
# 在新 VPS 解压此发行包后，从发行目录直接恢复并安装：
sh ./install.sh restore /root/vpskit.backup --server 203.0.113.20 --token-file /root/cloudflare-token
~~~

密码默认在终端隐藏输入，至少 12 字符；无终端时使用 --password-file FILE，文件权限需为 600 或更严格。备份使用带版本的 AES-GCM + scrypt 格式；默认不包含 Cloudflare Token。备份要求已应用的配置与编辑状态一致，需先处理未提交修改。restore 仅允许未初始化的新 VPS，且 --server 必填。恢复目标需要按新服务器重新配置 DNS、安全组并验证证书。

Go 模型读取 Python schema1 JSON，校验通过后归一为 schema2；这不等于兼容 Python 的旧加密备份格式或支持原地接管旧安装。若旧 /etc/vpskit/state.json 没有 Go 的 applied-state 快照，程序会拒绝不安全覆盖。保留原 Python 脚本、配置和备份，先在新 VPS 使用导出的 JSON 审阅并部署；不要在旧环境上直接试装来验证兼容性。

## 构建、测试与发布

从仓库根目录使用 go.mod 指定的 Go 版本或更高兼容工具链：

~~~sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o vpskit ./cmd/vpskit
sh scripts/release.sh
~~~

scripts/release.sh 在新的 dist/ 目录构建 Linux amd64/arm64 发行包、内部文件清单和外层归档清单。首次构建需要下载 go.mod/go.sum 锁定的依赖；运行管理器不需要 Go 或 Python。scripts/package.ps1 保留为早期专用 Windows 离线打包工具，它依赖工作区便携工具链；通用构建请使用上面的命令。

GitHub Actions 的 CI 执行测试、静态检查和交叉构建；版本标签 vVERSION 触发 Release 流程，标签必须匹配 internal/model/model.go 中的版本。源码推送不会自动发布版本或修改 VPS。vpskit upgrade VERSION 更新的是 sing-box 核心；使用 `vpskit update manager` 更新管理器，或用 `vpskit update all` 同时更新两者。

从新发行包再次运行 `sh install.sh` 可更新管理器并审阅现有配置；回车保留节点凭据。管理器和服务定义在同一事务中更新，失败共同恢复；不会自动改变已配置的 sing-box 核心版本。Linux CI/Release 另外运行已固定 SHA256 的双核心真实回环、Go race 检查和离线安装包拒绝测试。

真实核心回环测试需另设 VPSKIT_TEST_BINARY、VPSKIT_SING_BOX、VPSKIT_MIHOMO，缺少时相关用例明确跳过。复现方法及 Linux 实机验收矩阵见 docs/ACCEPTANCE.md；已有本机验收报告见 TEST-REPORT.md。

## 许可证

本项目独立源码使用 MIT，见 LICENSE。sing-box 及 Go 依赖分别遵循其上游许可证，不因本项目的 MIT 许可证而改变。此发行包不重新打包 sing-box 核心，也不包含第三方依赖源码；已链接模块和 Go runtime 的本地许可证/专利声明附于 third-party/，并纳入校验清单。
