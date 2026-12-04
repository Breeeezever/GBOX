# Changelog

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
