# NAT 三协议、域名证书与专用私有 CA（开发构建）

组合为 VLESS + REALITY + Vision、AnyTLS + REALITY、Hysteria2。一个 sing-box 核心承载三个入口；两个 REALITY 节点使用经过探测的外部 TLS 1.3/h2 目标。

| 节点 | 传输 | 公网入口示例 | 本机监听示例 |
| --- | --- | --- | --- |
| VLESS REALITY | TCP | 24430 | 443 |
| AnyTLS REALITY | TCP | 22123 | 22123 |
| HY2 | UDP | 24430 | 443 |

HY2 端口跳跃关闭。服务商规则和容器防火墙须分别设置；共享数字端口不代表 TCP 和 UDP 互相替代。

## 证书与导出

有自有域名时，可沿用 Cloudflare DNS01 / Let's Encrypt 或已有正规 CA 证书，客户端使用系统信任链。没有域名的个人部署可使用专用私有 CA，并通过可信渠道交付 CA 公共证书。两种方式都保持证书校验。

### 域名证书

- `server` 填小鸡公网 IP，`domain` 只填证书名称（例如 `origin.example.com`），不含 `https://` 或路径。客户端通过公网 IP 和 `external_port` 连接，以 `domain` 验证 HY2 证书。
- `certificate_mode` 设为 `cloudflare`，填写真实 ACME 联系邮箱，**删除旧 `hy2_ca`**。为防止新公开证书和旧私有信任混用，校验拒绝 cloudflare 模式携带该字段。
- 最小权限 Token 仅授权域名所属 Zone 的 Zone Read / DNS Edit。`configure` 首次隐藏输入或导入私密文件，也可先运行 `cf login --config node.json`；检查后保存于 `/etc/vpskit/cloudflare-token`，安装和续期复用。保留 `install --token-file`；详见 [Cloudflare 授权流程](CLOUDFLARE.md)。只读登录检查不代表写权限已验证。DNS01 不需要公网 80/443，也不要求改变现有网站的 A、AAAA 或代理开关。
- 证书流程只创建 `_acme-challenge.<domain>` 的 TXT，并只清理本次创建的记录。已有邮件网站可继续使用；Cloudflare 边缘 HTTPS 证书不等于小鸡已获得证书和私钥。
- 两个 REALITY 入口继续使用已经验证的外部 TLS 目标；不因填写 HY2 域名而自动切换为 self，不额外启动伪装站或 WS 服务。
- 客户端采用系统信任链，不携带私有 CA / 旧指纹，也不关闭校验；HY2 URI 恢复导出。完整三协议仍需 sing-box JSON，Mihomo 仅导出 VLESS 与 HY2。
- OpenRC daily periodic / crond 执行 `renew`；离到期不足 30 天时签发并应用。代码和本地 ACME 模拟通过不等于真实签发、续期及公网验收完成。

DNS Token 常驻小鸡扩大了失陷后的影响；需要隔离 DNS 权限时，在可信管理机签发，再使用 `files` 模式只向 VPS 交付证书链与叶私钥，此模式需另外安排证书更新。不要把 Token、节点凭据或私钥加入仓库。

### 专用私有 CA

新增可选状态字段 `hy2_ca`，内容为**一个当前有效、自签且可签发证书的根 CA 的 PEM 公共证书**。不接受叶证书、私钥、多证书或超大内容。该字段不生成证书、不改变系统信任库。省略时保持原导出行为。

1. 本机保管 CA 私钥；签发带实际 HY2 SNI 的服务端叶证书。
2. `certificate_mode` 设为 `files`；上传完整链（叶证书后附根 CA）和叶证书私钥，CA 私钥无需上传。
3. 将 CA 公共证书写入 `hy2_ca`，设置 `domain` 为叶证书 SAN 覆盖的名称。客户端连接仍使用 `server` 的公网 IP，不依赖这个 SNI 的公网 DNS。
4. `validate`、`render` 后，按正常 `install --chain-file ... --key-file ...` 流程安装。

sing-box JSON 内嵌 CA PEM，验证叶证书链、有效期、名称和用途。Mihomo YAML 固定**根 CA**的 SHA256，服务器必须发送完整链；当前验证核心对非叶证书的固定信任会继续验证叶证书链、时间和 SNI。避免改成叶证书指纹而丢失这条验证路径。

私有 CA 的 HY2 URI 无法可靠携带跨客户端一致的 CA 和名称验证策略，因此 `links.txt` 省略该 HY2 节点；请导入完整 sing-box JSON 或 Mihomo YAML。AnyTLS + REALITY 仍只在 sing-box JSON 中提供。`client-notes.txt` 同步解释这一限制。不要手动开启 `insecure` 或 `skip-cert-verify`。

替换根 CA 必须重新导入客户端；续签同一根 CA 下的叶证书可保留客户端信任。文件证书模式不自动续期，应在叶证书过期前签发替换。含新字段的状态不能直接交给拒绝未知字段的旧版管理器。

## Dun 对照

2026-12-10 核对 byJoey/dun 的 main，提交为 `b59a86cc4d8b4173872b33688f120541df5bdd25`。本次读了安装入口、协议安装、状态、核心配置、证书签发、服务及导出相关路径，没有执行其安装脚本。

- Dun 默认三协议为 REALITY、普通 AnyTLS、WS；HY2 是额外节点。GBOX 当前组合包含 AnyTLS + REALITY，客户端能力边界不同。
- Dun 在 `proto.go` 的 `tlsHostEnsure` 中选取 Cloudflare 域名，`acme.go` 的 `obtainCert` 使用 DNS01 向 Let's Encrypt 签发证书。它不是无需域名的自签部署。
- Dun 使用 `Port` / `PubPort` 区分本机与公网入口，映射模式中清空 HY2 跳跃范围；GBOX 采用明确的 `port` / `external_port` 和固定 UDP 入口。
- Dun 的 HY2 默认 gecko 混淆有客户端版本要求；本组合先保持普通 HY2，以真实连接验证兼容性。

源参考：<https://github.com/byJoey/dun/tree/b59a86cc4d8b4173872b33688f120541df5bdd25>。以上为独立设计对照，未复制其实现代码。
