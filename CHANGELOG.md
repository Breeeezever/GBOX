# Changelog

## 0.2.2 — 2026-12-04

- 修复已安装环境从新版发行包 configure 时未更新管理器和服务定义；与配置共同提交、共同回滚，保持核心版本。
- 修复 apply 忽略 `--core-file`；拒绝多余位置参数，init 支持邮箱和证书模式。
- 保留配置卸载后，可用同一 configure 入口重装缺失核心并恢复部署。
- AnyTLS + REALITY-only 的 Mihomo 导出改为 REJECT，避免静默直连。
- 事务快照增加 SHA256，先检查完整恢复源再停服务/修改文件，保留旧 journal 兼容。
- 显式启动及回滚清理本工具的 systemd 失败/启动限速状态。
- 新增真实 systemd 用户级依赖切换验收；CI 与 Release 增加已锁定摘要的双核心协议测试和 race 检查。

参考比较、测试方法和实机验证边界见 [docs/REVIEW-022.md](docs/REVIEW-022.md)。
