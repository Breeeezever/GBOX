# GBOX 0.2.2 深入复核

> 阅读范围更正（2026-12-04）：本报告原先的“重点阅读”表述超过了当时实际完成的阅读深度。当时主要审阅 GBOX，dun 读了部分安装/服务实现，AgroSB 多处只做了函数检索；不能据此称为完整方案审阅。后续已补读关键函数正文及调用链，新的范围、设计取舍和源码位置以 [REVIEW-023.md](REVIEW-023.md) 为准。下文 GBOX 修复及已执行测试记录保留。

本轮按已有的 Go 管理器 + 独立 sing-box 架构检查。参考源码只用于比较行为与设计，未复制第三方实现。GBOX 不是 S-UI 插件，不接管面板数据库。

## 参考版本与取舍

2026-12-04 核对远端 HEAD，均与本地参考仓库一致：

| 参考项目 | 固定提交 | 重点阅读 | 对 GBOX 的落实 |
| --- | --- | --- | --- |
| [用户的 AgroSB fork](https://github.com/Breeeezever/AgroSB/tree/773397016db5b8469df4668895160c6b11f583c0) | `773397016db5b8469df4668895160c6b11f583c0` | `sing-box.sh` 的 `change_config`、`wait_service_active`、服务封装、核心升级；`config.conf` | 保持统一状态、按协议生成、修改后同步导出；升级先校验候选再启用；安装入口始终指向 GBOX。 |
| [dun](https://github.com/byJoey/dun/tree/b59a86cc4d8b4173872b33688f120541df5bdd25) | `b59a86cc4d8b4173872b33688f120541df5bdd25` | `main.go`、`sys.go`、`singbox.go`、`web.go`、`acme.go`、`install.sh` | 保持便携 Go 管理器、独立核心、内置 TLS 站点与 WS；补齐管理器升级和 systemd 启动限速恢复。 |

这里的 AgroSB 是前序聊天中用户提供的 `Breeeezever/AgroSB`，不是另一个同音的 `yonggekkk/argosbx`。本轮不扩展为 Xray/Argo/WARP 多核心工具，也不引入公开订阅接口。AnyTLS + REALITY 继续使用原生 sing-box JSON。

## 已修复的可复现缺口

1. **从新版发行包执行 configure，已安装机器仍保留旧管理器。**原代码只在首次安装分支复制管理程序和写服务文件。现在每次激活都在事务内刷新管理器与服务定义；更新管理器不隐式升级核心。失败会一起恢复管理程序、服务文件和配置。`apply --core-file` 也不再静默忽略显式提供的核心文件。
2. **AnyTLS-only 的 Mihomo 导出静默直连。**该组合不被 Mihomo 支持，原来生成空代理组并回退 DIRECT。现在输出 REJECT，避免用户误以为已走代理。其他受支持节点仍照常导出。
3. **损坏快照可能先删除候选文件，再发现无法恢复。**新快照逐文件记录 SHA256；恢复前检查所有源文件的类型、大小、存在性和摘要。缺失或损坏时不修改运行文件、不停止服务，并保留 journal。旧版无摘要 journal 仍可恢复，但不能提供新版的损坏检测保证。
4. **失败重启撞到 systemd 的启动频率限制，回滚也可能起不来。**显式激活和恢复只对本项目四个依赖服务执行 reset-failed；不会清除其他服务状态，也不取消自动重启的速率限制。
5. **多余命令参数被静默丢弃。**无位置参数的命令拒绝多余参数；无参数管理入口在执行系统操作前检查输入。init 增加 `--email` 和 `--certificate-mode`，支持完整生成可审阅配置。
6. **CI 缺少真实协议核心。**CI 与 Release 流程都下载固定版本、固定 SHA256 的 Linux 便携核心，运行四协议 sing-box、三协议 Mihomo 回环及 race 检查；下载失败或摘要不符会阻止发布。原有 Windows 测试、静态检查和双架构构建保留。
7. **保留配置卸载后无法从默认入口重装。**configure 现在分别判断已保存状态和核心是否存在；保留配置但核心缺失时重新安装核心，已有核心的管理器更新保持原版本。

## 验证方式

- Windows：使用便携 Go 工具链及已有 sing-box 1.14.7、Mihomo 1.19.34，重新构建 CLI 后运行完整测试。
- Linux：Windows 交叉构建各包测试二进制，在现有 Ubuntu 24.04 WSL2 内实际执行。Linux 文件权限、符号链接及真实协议回环与 Windows 结果分别记录。
- systemd：`internal/platform/systemd_live_test.go` 可通过 `VPSKIT_SYSTEMD_USER_TEST=1` 显式启用。使用真实用户级 systemd 调度生成的单元和临时脚本进程，验证需要网站 → 不需要网站 → 再启用网站，以及极低启动次数限制下的多次激活。自动清理运行时链接；不启用开机启动，不调用 nft，不绑定公网端口。
- 服务替身测试另覆盖管理器/服务定义共同提交与共同回滚、损坏快照不停止运行服务、旧 journal 恢复。

systemd 测试验证的是调度行为；fixture 进程不等于真实部署的 sing-box 服务。真实协议测试是回环连接，不能证明公网可达或 CDN 正常。

## 仍需目标 VPS 的验收

真实 root 安装与整机重启、OpenRC 服务调度、arm64 运行、Cloudflare/ACME 真实签发续期、nft 跳跃、BBR、CDN、公网 TCP/UDP 和跨 VPS 恢复仍需目标环境。本地测试不使用 Cloudflare Token，不修改生产 DNS，不在 Windows 注册服务。

详见 [ACCEPTANCE.md](ACCEPTANCE.md)。本报告不把“已有实现”和“已通过实机验收”混为一项。
