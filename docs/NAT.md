# NAT 端口配置与升级验收

适用于服务商将公网端口转发到容器或 VPS 的场景。v0.2.4 用户请先按[升级手册](OPERATIONS.md)更新管理器。程序只配置本机服务和客户端导出；映射规则须先在服务商面板创建。

## 两种端口

- `nodes.<kind>.port`：本机监听端口，也是本机防火墙、端口占用检查及健康检查使用的端口。
- `nodes.<kind>.external_port`：客户端连接的公网入口端口。省略或为 `0` 时跟随 `port`；显式值允许 `1–65535`。
- `server`：服务商提供的公网 IP 或直连域名。TLS 域名、SNI、REALITY 密钥、凭据不随映射变化。

每个节点只有一个公网入口端口，未单独配置 IPv4/IPv6 映射。TCP 与 UDP 可使用相同数字；三个 TCP 节点不能争用同一公网入口。停用节点不占用端口，重新启用时再检查。

`external` 和 `nodes.<kind>.target` 仍表示 REALITY 伪装目标，与 NAT 公网入口无关。现有 schema 1/2 配置缺省保持原行为。携带非零 `external_port` 的配置无法交给不认识该字段的旧管理器；回退前应先处理配置及客户端入口。

## 端口分配示例

以下端口仅为示例，公网地址使用文档保留地址 `203.0.113.10`，请替换为实际地址：

| 用途 | 协议 | 公网入口 | 本机监听 |
| --- | --- | --- | --- |
| SSH | TCP | 20220 | 22 |
| VLESS REALITY | TCP | 24430 | 443 |
| Hysteria2（可选） | UDP | 24430 | 443 |
| WS TLS（可选，直连） | TCP | 28443 | 8443 |
| AnyTLS REALITY | TCP | 22123 | 22123 |
| 预留 | TCP/UDP | 22223 | 22223 |

SSH 由操作员维护，GBOX 不管理其配置或映射。服务商同时映射 TCP/UDP 不要求本机在两种传输上都运行服务；按实际启用的节点放行即可。

资源较少时可先只用 VLESS REALITY + AnyTLS REALITY，并为两个节点选择已验证可用的外部 REALITY 目标。该组合无需本机证书或 web 服务；实际内存、PID、磁盘余量仍须在目标环境测量。

~~~sh
# 将 target.example.net 换成实际通过 TLS 1.3/h2 探测的目标
vpskit init --out base.json --server 203.0.113.10 \
  --only reality,anytls --external-sni target.example.net
vpskit node reality --port 443 --external-port 24430 \
  --config base.json --out reality-nat.json
vpskit node anytls --port 22123 --external-port 22123 \
  --config reality-nat.json --out node-nat.json
vpskit validate --config node-nat.json
vpskit render --config node-nat.json --out ./nat-review
~~~

检查 `nat-review/server.json` 中两个本机端口为 `443`、`22123`；sing-box 客户端中对应 `server_port` 为 `24430`、`22123`。Mihomo 和 URI 仅包含支持的节点，AnyTLS + REALITY 继续只导出 sing-box JSON。这些文件包含凭据，须保存在私有目录。

安装与应用沿用 README 中的流程。已有部署可先预览，再显式应用：

~~~sh
vpskit node reality --port 443 --external-port 24430 --dry-run
vpskit node reality --port 443 --external-port 24430
# 取消显式映射后，客户端端口跟随本机监听；先确认服务商侧规则也适配
vpskit node reality --external-port 0 --dry-run
~~~

## 防火墙与组合限制

- 本机防火墙放行映射后的目的端口，例如 TCP `443`，服务商侧放行/转发公网 TCP `24430`。程序不自动改已有防火墙，也不更改服务商面板。
- HY2 固定 UDP 端口可独立映射；必须有 UDP 转发。异端口 `external_port` 与 `hop` 不能同时启用。保持同端口的跳跃范围须由服务商逐端口原样转发到相同本机端口，且容器有 nftables 能力。只开放一个入口不能代表整个范围可用。
- WS CDN 只支持监听端口和公网入口一致的现有模式；CDN 源站端口覆盖规则未由本项目管理。`28443 → 8443` 的 WS 示例使用直连，须将 `cdn` 设为 `false`，并准备覆盖 WS 域名的有效证书。
- 公网入口与本机端口分别检查冲突；REALITY 目标若解析到自身公网入口或本机接口监听会被拒绝。共享 NAT IP 上未映射到本机的端口不因数字恰好等于本机端口而被误判为回环。

## 已有 NAT 实例的升级验收

1. **记录基线**。在外部设备保留原客户端。逐个选择已启用的节点，检查 HTTPS 请求和出口地址。已开启订阅时，记录原链接的响应状态、刷新周期和节点数，避免将链接写入公开日志。
2. **备份与预览**。在服务器执行 `vpskit doctor` 并创建加密备份。核验发行包后，在解压目录执行 `sh ./install.sh update local`。只升级管理器时，预览中的核心版本应保持不变。
3. **切换服务**。保留 SSH 会话，在可短暂中断连接的时段执行 `sh ./install.sh update local --yes`。等待服务恢复后执行 `vpskit version --json` 和 `vpskit doctor`。正式包的 `channel` 应为 `stable`，`commit` 应与发布标签一致。
4. **核对状态**。用 `vpskit status --json` 确认 `transaction_pending=false`、`editable_state=applied`。将 `listeners` 中的协议、本机端口和公网端口逐项与服务商面板比对。小内存容器还应比较升级前后的 OOM 终止计数。
5. **复测公网**。使用原客户端和原订阅链接重复第一步。TCP 和 UDP 分别测试。若只有一项失败，先核对该协议的映射、客户端端口和服务状态，保留备份及现场日志。

## 验证边界

新增回归覆盖旧配置、保存/读取、端口冲突、导出、CLI 候选、预览、回退及 DNS 回环判断。真实核心测试使用本地 TCP/UDP 转发，让导出的公网端口连接到不同的监听端口，并保留原有 TLS 验证；这仍是回环实验。

本机 `validate`、`doctor`、健康检查和回环实验不能确认服务商映射、云防火墙、公网客户端或 OpenRC 整机重启可用。目标机验收须从外部设备验证实际 TCP/UDP 入口，检查服务进程及资源余量，再按 [ACCEPTANCE.md](ACCEPTANCE.md) 完成相关项目。
