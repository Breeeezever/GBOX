# GBOX 0.2.4 深入审阅与修复

日期：2026-12-04。基线为 `93c3af177bc755d45304d01deabd73c1e03b44f2`。本轮从源码调用链追到失败行为，新增回归先在原实现上失败，再修复。以下四项修复进入 0.2.4，历史 v0.2.3 发行包不包含这些修复。

## 1. 自动续期会丢失未应用编辑（P1）

**触发与影响：**用户编辑 `state.json` 后尚未 apply，此时证书进入续期窗口。`renew` 从 `applied-state.json` 取旧部署，经 `activate` 进入 `Engine.Apply`；原实现成功时重写 state，失败时又用 applied 覆盖回滚快照，因此成功和失败两条路径都会丢失编辑。

**修复：**`app.Options.PreserveEditable` 仅允许重用与已提交状态语义相同的配置。renew 显式启用它，保留原始 editable 快照且不在提交时重写 state；原有证书、服务、导出与应用状态仍处于同一事务中。新模式不要求草稿通过 JSON 校验，也不能借此绕过普通 apply 去修改部署。显式 apply 仍按原契约在失败时恢复已提交配置。

**验证：**成功与健康检查失败两种场景均保留待应用端口；模拟中断后启动恢复保留未完成的 JSON 草稿并恢复旧证书；尝试用维护模式修改已提交端口在准备副作用前被拒绝。

代码：`cmd/vpskit/main.go` 的 renew/activate，`internal/app/app.go`。回归：`internal/app/renewal_test.go`。

这里保留的是事务开始前的编辑；不承诺与绕过管理锁、在事务期间直接改写文件的外部编辑器合并修改。

## 2. 节点名与 Mihomo 内置代理冲突（P2）

**触发与影响：**将支持 Mihomo 的节点改名为 `REJECT`、`REJECT-DROP`、`PASS` 或 `COMPATIBLE`。原模型校验与渲染成功，但真实 Mihomo 1.19.34 的 `-t` 对这四个名称都返回 `duplicate name`，用户无法导入。原生 sing-box 配置检查不会发现此兼容性问题。

**修复：**将四个名称加入统一模型的保留名列表，延续现有大小写不敏感规则，在生成或应用前拒绝。原先已存在的这些名称需改为普通名称后再验证。本次实测 `GLOBAL` 和普通名称通过 Mihomo 检查，没有把它们列入失败发现。

**验证：**原 v0.2.3 CLI 渲染成功、Mihomo 检查失败的结果已留证；新增模型回归覆盖四个名称及大小写变体，正常配置继续参加双核心回归。

代码：`internal/model/validate.go`。回归：`internal/model/reserved_names_test.go`。

## 3. 事务写入能超过恢复读取上限（P2）

**触发与影响：**网站包含大量很小的文件，内容总量未达到 512 MiB，但绝对路径、blob 名、权限和 SHA256 组成的 JSON 元数据超过 4 MiB。原 `save` 仍成功发布，随后 `Open` 却以 metadata too large 拒绝；若这时中断，恢复入口无法读取自身创建的日志。

**修复：**日志发布前使用与读取一致的 `maxJournalBytes` 上限。初始快照超限在 Prepare 之前失败；后续日志更新超限保持前一个可读取的磁盘日志。

**验证：**用 20,000 个小文件的真实格式元数据复现“写入成功、读回失败”，不在磁盘创建 20,000 个文件；修复后写入拒绝，原日志逐字节不变。原有损坏快照及旧格式日志恢复测试继续运行。

代码：`internal/store/store.go`。回归：`internal/store/journal_limit_test.go`。

## 4. 网站热加载与签发校验不一致（P2）

**触发与影响：**运行中的网站读取到同域名、未过期且密钥匹配的新证书，但它只声明未知用途，或包含不支持的关键扩展。签发模块会拒绝，原网站缓存却接受并替换旧有效证书，导致正常校验的客户端拒绝连接。

**修复：**提取 `cert.ValidatePair`，网站首次加载和热加载使用同一材料校验函数。无效替换保留仍有效的旧缓存；有效的新证书照常切换。该函数校验密钥、域名、时间、用途和关键扩展，不声称建立公共 CA 信任。

**验证：**使用 Go x509 客户端验证器并显式信任测试证书，将失败原因限定到用途/扩展。两类无效证书在原热加载路径均可复现；修复后启动拒绝、热加载保留旧缓存。“serverAuth 加未知用途”和“未知非关键扩展”作为正向对照继续成功。

代码：`internal/cert/cert.go`、`internal/web/tls.go`。回归：`internal/web/tls_validation_test.go`。

## 阅读范围与边界

本轮追查了 CLI 的安装/apply/renew/upgrade/restore/rotate 编排，app 的准备、激活、提交及恢复，store 快照与日志边界，model 校验和 client 多格式导出，cert 的 DNS01/证书对激活，web 的路径访问、WS 固定反代与 TLS 缓存，以及 platform 的端口归属、服务启动/恢复、nft 与 BBR 边界。另检查了核心下载的来源、重定向、摘要和归档约束，以及两个安装入口的校验和调用方式。

AgroSB/dun 的固定版本方案对照沿用 [REVIEW-023.md](REVIEW-023.md)。本轮重点是 GBOX 的可复现边界缺陷，没有把旧报告或通过的 CI 当作再次完成第三方全仓审计的证明；也未逐项重测所有交互向导分支。

尚未验收真实 root VPS 安装/重启、OpenRC 调度、arm64 执行、生产 Cloudflare/ACME、nft/BBR、CDN、公网和跨机恢复。本地回归不等于这些目标环境的通过证据。

## 本轮验证记录

| 检查 | 结果 |
| --- | --- |
| Windows amd64 全量，CLI 与双核心开启 | 11 包通过；572 个测试 PASS 事件，5 个符号链接权限 SKIP，0 FAIL |
| Ubuntu 24.04 WSL2 amd64 全量，CLI 与双核心开启 | 11 包通过；575 个测试 PASS 事件，0 SKIP，0 FAIL |
| 实际协议回环 | sing-box 四协议、Mihomo 三协议及 HY2 错误 CA/域名拒绝通过 |
| 真实私网路由 | TCP/UDP 地址及域名的允许对照与拒绝测试通过 |
| systemd 用户级 | 现有临时服务的依赖切换与启动限速恢复测试通过 |
| 静态检查 | go vet、git diff --check 通过 |
| 构建 | Linux amd64/arm64 构建通过；arm64 未执行 |
| race | 本地未执行；CI/Release 在 Ubuntu 对本版本执行真实双核心与 race，最终结果以对应版本的 Actions 为准 |

PASS 事件含子测试，不是独立功能数量。Windows 的符号链接跳过项在 Linux 执行。Linux 采用 Windows Go 工具链交叉构建测试二进制，在现有 WSL 中实际执行；不是仅交叉编译后宣称通过。

统计、原始日志 SHA256 以及原版/修复版节点名称对照见 [验证摘要](../evidence/review-deep-20261204.json)。上述本地全量测试在版本号升级前执行；修复代码不变，0.2.4 版本入口另行验证，最终提交由 CI/Release 完整检查。见 [测试报告](../TEST-REPORT.md) 与 [v0.2.4 Actions](https://github.com/Breeeezever/GBOX/actions?query=branch%3Av0.2.4)。本轮在独立工作目录保存日志和测试二进制，历史 v0.2.3 发行包保留。
