# GBOX 0.2.3：参考项目审阅与优化

日期：2026-12-04。此次按关键函数正文、状态写入顺序及调用关系审阅，区分设计目标、可借鉴行为与实现缺口。参考代码未复制进 GBOX。此前报告对阅读深度的过度表述已在 REVIEW-022.md 开头更正。

## 两个参考项目的设计侧重点

| 项目及固定版本 | 主要侧重点 | 对 GBOX 的启发 |
| --- | --- | --- |
| [Breeeezever/AgroSB](https://github.com/Breeeezever/AgroSB/tree/773397016db5b8469df4668895160c6b11f583c0) | Shell 管理器；广泛协议/客户端覆盖、交互细项、Argo/CDN、多种订阅及接入路径。状态多从生成文件回读。 | 按协议和字段操作、修改预览，以及端口/跳跃/导出联动；客户端能力要分别处理。 |
| [byJoey/dun](https://github.com/byJoey/dun/tree/b59a86cc4d8b4173872b33688f120541df5bdd25) | Go 管理器配独立核心；围绕个人 VPS 将协议安装、DNS、证书、站点、服务与订阅串成运维闭环。 | 清晰状态结构、协议增删入口、证书按实际依赖管理、区分监听端口与公网映射端口。 |

这不是项目优劣排名。GBOX 继续围绕双 REALITY、官方 sing-box、私有导出和可恢复变更做取舍。dun 的普通 AnyTLS/TLS 与 AgroSB 的普通 AnyTLS/自签证书均不能直接作为 GBOX AnyTLS + REALITY 的客户端模板。

## AgroSB：本次核对的关键路径

以下链接均固定到提交 `773397016db5b8469df4668895160c6b11f583c0` 的 `sing-box.sh`：

- [安装编排 L6093](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L6093)：生成配置、核心 check、服务启动与就绪等待、订阅失败降级。基本配置生成见 L4931，REALITY/HY2/WS/AnyTLS 渲染见 L5201、L5258、L5515、L5673。
- [配置修改 L802](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L802)：独立设置入口；指纹、客户端地址等可只重新导出。端口修改 L3111–3301 会同步上下游与跳跃，并提供预览。
- [协议调整 L7217](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L7217)：从已有配置读取协议、保留/新增/删除，重新生成和 reload。阅读重点是选择、删除和末端应用流程，未逐个审阅所有非 GBOX 协议的参数分支。
- [服务定义 L5760](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L5760)：systemd/OpenRC；命令包装 L2640、就绪检查 L2378。卸载 L7617 包含后台停止与自身文件清理。
- [节点回读 L5938 / 导出 L6249](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L5938)：回读生成文件，按监听端口排序、多格式分别拼接，L6990 汇总 sing-box，L7182 发布输出。重点核对回读、排序、GBOX 相关字段和发布步骤，未把所有客户端模板逐项实测。
- [核心升级 L7691](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L7691)：候选核心校验、可选基础配置重建、替换/等待启动。失败分支恢复旧二进制，却没有恢复重写的基础配置，之后删除备份。GBOX 保持二进制与配置共同回滚。
- [证书 L4176](https://github.com/Breeeezever/AgroSB/blob/773397016db5b8469df4668895160c6b11f583c0/sing-box.sh#L4176)：此路径为本地自签证书，不是 dun 的 DNS01。L4827的配置加载使用 Shell source；GBOX 保留严格 JSON。L5184 的无 xxd 回退会把 REALITY 私钥放入远端请求；GBOX 保留本地密钥生成/派生。

## dun：本次核对的关键路径

链接均固定到 `b59a86cc4d8b4173872b33688f120541df5bdd25`：

- [main.go](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/main.go)：入口、firstSetup 与自更新/迁移；[state.go](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/state.go)：主状态、协议存在性、原子保存、Port/PubPort。
- [proto.go L316](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/proto.go#L316)：安装/移除四协议，DNS 记录备份与恢复、域名更换、证书按依赖释放。映射模式使用单 UDP 端口，避免导出不可用跳跃范围。
- [singbox.go L215](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/singbox.go#L215)：applyAll 在候选配置检查前保存状态；失败可能留下“状态已变、运行配置未变”。GBOX 新入口复用完整事务，不复制此提交顺序。
- [sys.go](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/sys.go)：服务定义、启动限速恢复、OpenRC 依赖/日志、端口归属、映射、公网地址和 BBR。menu.go 的核心/管理器升级及卸载分支另行核对；未逐项审阅所有菜单。
- [web.go](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/web.go)：证书热读取、本地 REALITY 回落、CF WS 来源检查、订阅实时读状态、续期与规则刷新循环。[sub.go](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/sub.go)：地址校验、CF 优选缓存、节点构造、URI/Mihomo 导出和分组。未运行其完整部署或所有外部抓取。
- [acme.go L35](https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/acme.go#L35)：权威 TXT 轮询、证书保存、签发和 NS 提示。超时等待未返回错误，且挑战流程会删除同名已有 TXT；GBOX 保留超时报错与只清理自身创建记录的机制。

## 已落实到 GBOX

1. **单节点操作。**`node reality|anytls|ws|hy2` 支持启停、端口、名称、指纹；HY2 支持跳跃范围和间隔。停用保留原凭据及参数，重新启用不换 UUID/密码/密钥。新入口沿用统一模型、渲染、证书依赖与原事务；最后一个节点不能停用。
2. **审阅后应用。**`--dry-run` 只读预览，不输出凭据，不写文件/恢复事务/申请证书/重启。`--config --out` 创建独立候选，拒绝覆盖已有文件。已安装状态存在手工未应用编辑时拒绝直接修改，避免丢失编辑。相同设置无需重新激活；实际修改目前仍走完整激活，尚未实现纯客户端字段的免重启提交。
3. **修复解析顺序。**真实 sing-box 1.14.7 的受控测试中，原规则拦截 IP 直连，却允许域名解析后访问 127.0.0.1。现在显式采用系统 DNS，在私网匹配前 resolve。测试以本地固定 DNS 替身和 SOCKS 入口隔离路由行为，分别运行允许访问的对照组与生产拦截规则；协议握手由已有四协议回环单独覆盖。此项不是对两个参考项目作出的漏洞结论。
4. **离线文档完整性。**发行包包含 README 引用的 CHANGELOG 与 TEST-REPORT，bootstrap 路径白名单及归档测试同步更新。

## 后续单独评估的能力

- dun 的公网映射端口：有实际 NAT VPS 需求时引入独立字段，并验证所有客户端、跳跃和防火墙语义；本轮不假装已支持。
- AgroSB 的纯客户端参数免重启：需要独立的导出事务及恢复策略，不能简单绕开当前事务。
- Argo/WARP、多协议、公开订阅、CF 自动建记录/改 SSL 策略、第三方优选源：扩大外部依赖和公开接口，需要单独的产品需求与验收。
- 两个项目的全部依赖、所有协议/客户端、所有外部服务和真实 VPS 安装不属于本次完整验证范围。此报告是关键流程的源码审阅，不是全仓库安全审计证明。

## 验证记录

最终执行结果见 [../TEST-REPORT.md](../TEST-REPORT.md)。真实 root VPS 安装/重启、OpenRC 调度、arm64 执行、生产 Cloudflare/ACME、nft/BBR、CDN、公网与跨机恢复仍按 [ACCEPTANCE.md](ACCEPTANCE.md) 单独验收。
