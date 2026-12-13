# Changelog

## 0.3.0 候选版 — 2026-12-13

- 新配置默认使用 sing-box 1.14.9，仍可管理 1.14.7。新增 `update check/core/manager/all/local`，已有部署可通过本地发行包迁移。
- 节点支持多段 HY2 跳跃、WS Host/路径/CDN、REALITY 目标与继承。配置变更、导出和健康检查共用同一端口范围。
- 新增 `domain show/check/set`、`cert status/check`、私有根签发链检查及 `cf check`。交互配置引入的 CF 授权纳入应用回滚。
- BBR 验证写入结果，失败恢复修改前状态。`kernel update` 独立预览和执行，不自动重启。
- 订阅默认关闭，新增脱敏状态、刷新间隔、监听器隔离、Host/SNI 检查与离线防覆盖。详见 [运维手册](docs/OPERATIONS.md)。

- 补齐一键安装的 HTTPS 在线订阅：独立随机令牌、四种格式、实时已提交状态、查看/启用/轮换/禁用、NAT 独立端口，复用 Go HTTPS 与事务、自启、证书续期。详见 docs/SUBSCRIPTIONS.md。

- 新增节点级 `external_port` / `node --external-port`，将本机监听端口与客户端公网入口分开；0 或省略时保持旧配置行为。
- sing-box、Mihomo 和 URI 导出使用公网端口；配置向导、菜单、预览、状态及放行提示同步显示两侧端口。
- 分别检查本机监听冲突和公网入口冲突；REALITY 目标回环防护区分本机接口与 NAT 公网入口。
- 拒绝无法自动推导的 CDN 异端口源站和 HY2 异端口跳跃组合；增加 NAT 导出、CLI 候选和真实核心转发回环测试。

配置方法与验证边界见 [docs/NAT.md](docs/NAT.md)。这些变更尚未包含在 v0.2.4 发行包中。

## 0.2.4 — 2026-12-04

- 自动续期只重用已提交配置，保留事务开始前已有的 `state.json` 编辑；成功、失败回滚及启动恢复均覆盖，未完成的 JSON 草稿也不会阻止续期。
- 拒绝与 Mihomo 内置代理冲突的节点名 `REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`（沿用不区分大小写的保留名规则）。
- 事务日志在发布前检查与恢复读取相同的 4 MiB 上限，避免大量小文件生成无法恢复的日志。
- 网站证书热加载复用签发阶段的密钥、域名、有效期与用途校验；未知用途或不支持的关键扩展不再替换有效缓存。

复现、修复和验证边界见 [深入审阅报告](docs/REVIEW-DEEP-20261204.md)。这些修复从 0.2.4 起提供；历史 `v0.2.3` 发行包不包含本节修复。

## 0.2.3 — 2026-12-04

- 修复域名解析到私网时绕过 `ip_is_private` 拦截：服务端先解析，再匹配地址；增加实际 sing-box TCP/UDP 对照及拒绝测试。
- 新增 `node` 单协议启停、端口、名称、指纹和 HY2 跳跃修改，以及菜单入口。保留凭据，使用原有应用/回滚事务；不覆盖已有未应用编辑。
- 新增 `node --dry-run` 只读预览、`--config FILE --out NEWFILE` 离线候选；预览不输出凭据，输出拒绝覆盖已有文件。
- 发行包补齐 README 引用的 CHANGELOG.md、TEST-REPORT.md，下载入口同步接纳这些文档。
- 补充固定源码版本的 AgroSB/dun 设计对照，并更正 0.2.2 报告对当时参考源码阅读范围的表述。见 [docs/REVIEW-023.md](docs/REVIEW-023.md)。

## 0.2.2 — 2026-12-04

- 修复已安装环境从新版发行包 configure 时未更新管理器和服务定义；与配置共同提交、共同回滚，保持核心版本。
- 修复 apply 忽略 `--core-file`；拒绝多余位置参数，init 支持邮箱和证书模式。
- 保留配置卸载后，可用同一 configure 入口重装缺失核心并恢复部署。
- AnyTLS + REALITY-only 的 Mihomo 导出改为 REJECT，避免静默直连。
- 事务快照增加 SHA256，先检查完整恢复源再停服务/修改文件，保留旧 journal 兼容。
- 显式启动及回滚清理本工具的 systemd 失败/启动限速状态。
- 新增真实 systemd 用户级依赖切换验收；CI 与 Release 增加已锁定摘要的双核心协议测试和 race 检查。

参考比较、测试方法和实机验证边界见 [docs/REVIEW-022.md](docs/REVIEW-022.md)。
