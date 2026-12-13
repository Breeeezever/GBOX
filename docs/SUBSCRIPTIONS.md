# HTTPS 在线订阅

0.3.0 的 `configure` 默认保持订阅关闭。启用后生成独立的 256 位随机令牌。菜单 16 可查看状态和轮换令牌。日常安装、更新和状态输出不打印链接。需要导入时在私密终端运行 `vpskit subscription show`。旧版 v0.2.4 不含本功能。

`subscription enable --interval-hours 12` 设置建议刷新间隔，允许 1–168 小时，默认 6 小时。启用、轮换或停用时加 `--dry-run` 可查看脱敏结果。独立端口只在该监听器发布订阅。共用模式优先使用 self REALITY 回落，再选 WS，校验 HTTP Host 和 TLS SNI。反向代理需保留已配置的订阅域名，应禁用对应路径的访问日志和缓存。

## 数据流与入口

沿用 Go 管理器的 HTTPS 服务，不新增 nginx、Caddy 或面板。请求为 /sub/TOKEN/FORMAT，每次从 applied-state.json 读取已提交配置，交给现有 client.Render 生成。state.json 的未应用修改不会发布；凭据或节点修改成功后，订阅自动反映新配置。

订阅令牌与节点密码、Cloudflare Token 分开。错误或失效令牌返回 404；只支持 GET、HEAD；响应禁止缓存，不记录 URL 访问日志。固定允许四种格式，不将私有导出目录挂为静态目录，不提供服务端 JSON、REALITY 私钥或 CF 凭据。

| 格式 | URL 末尾 | 节点范围 |
| --- | --- | --- |
| sing-box 完整配置 | sing-box.json | 所有启用协议，包括 AnyTLS + REALITY |
| Mihomo 配置 | mihomo.yaml | VLESS REALITY、WS、HY2；省略 AnyTLS + REALITY |
| 通用 Base64 | base64 | 对可移植 URI 列表进行 Base64 编码 |
| 明文节点 URI | links.txt | 与本机 URI 导出一致 |

HY2 使用私有 CA 时，通用 URI 无法携带完整验证策略，该节点只在 sing-box/Mihomo 文件中提供。只有不支持格式的节点时，继续沿用现有导出的拒绝策略，不伪造兼容条目。

## 配置方式

已有 self REALITY 或 WS HTTPS 入口时可以共用：

~~~sh
vpskit subscription enable
vpskit subscription show
~~~

共用模式 port=0，地址继承对应入口的公网端口。self REALITY 的本地回落和独立订阅监听只响应站点与订阅，不代理 WS 后端。external REALITY 没有自己的回落站点，需要显式指定独立端口。

NAT 独立入口示例：服务商已将公网 TCP 28443 映射到容器 TCP 8443，订阅子域名 DNS only 解析到公网 IP。

~~~sh
vpskit subscription enable --domain sub.example.com --port 8443 --external-port 28443
vpskit subscription show
vpskit subscription rotate
vpskit subscription disable
~~~

端口、域名、令牌保存在 subscription 对象；端口冲突、服务健康检查、自启、卸载和事务回滚纳入现有生命周期。订阅域名加入证书 SAN；Cloudflare 模式通过现有 DNS01 签发和续期，files 模式要求已有证书覆盖该域名。CLI 不改动现有网站 DNS，不替服务商创建映射，也不自动放行主机防火墙；安装输出分别显示本机端口和公网端口。

离线生成候选，原配置保持不变：

~~~sh
vpskit subscription enable --config node.json --out candidate.json --domain sub.example.com --port 8443 --external-port 28443
vpskit validate --config candidate.json
vpskit apply --config candidate.json
~~~

rotate 只轮换订阅令牌，节点凭据保持；成功后旧 URL 立即失效。disable 清除订阅授权，后续请求为 404。订阅地址本身具有客户端导出权限，应与节点凭据一样私密保存。

## 参考与验收

参考 dun 固定提交 b59a86c 的 web.go：令牌路径、实时状态读取和禁止缓存；参考 AgroSB 固定提交 7733970 的多格式导出和修改后同步刷新。GBOX 独立实现，继续以已提交状态为发布基线，并保留 AnyTLS REALITY 的客户端能力限制。

新增覆盖：鉴权、HEAD/GET、编码路径与越界拒绝、令牌轮换/禁用、草稿隔离、NAT 两侧端口、证书域名集合、共用/独立入口的真实 TLS1.3/h2，以及离线 CLI 候选。实机与构建结果见 TEST-REPORT.md；不将本地测试推算为所有系统或客户端前端均已验证。
