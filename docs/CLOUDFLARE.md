# Cloudflare 授权与证书自动化

首次授权后，GBOX 复用受限 API Token，识别证书域名所属 Zone，通过 DNS01 签发并按既有 systemd/OpenRC 调度续期。菜单 `15 CF 授权` 和首次 `configure` 已接入该流程；没有额外常驻登录服务。

## 只读预检与保存

`vpskit cf check --config node.json --token-file /root/cf-token` 可在部署前检查所有证书域名，不写入授权文件。`cf login` 在检查成功后单独保存凭据。`configure` 的新凭据随部署事务提交，失败时恢复之前的授权。`cf logout` 仅移除本地凭据，撤销远端授权需在 Cloudflare 管理台操作。

## 权限范围

- 默认凭据为限定目标 Zone 的 API Token，权限固定为 Zone Read 与 DNS Edit；不增加 Global API Key 入口。
- 首次隐藏输入或从私密文件导入；检查通过才保存为 `0600`，安装、修改与定时续期自动复用。
- 证书采用 Cloudflare DNS01 与 Let's Encrypt，客户端保留系统信任链和名称校验。已有证书继续使用 `files` 模式。
- 只创建和清理本次 ACME TXT，保留既有 A、AAAA、代理状态和其它记录。
- 当前交付以 Token 流程为准；浏览器 OAuth 留待独立需求，不阻塞命令行部署。

## 首次授权

1. 在 Cloudflare 创建自定义 API Token，资源只包含目标 Zone；权限选择 `Zone → Zone → Read`、`Zone → DNS → Edit`。
2. 执行 `vpskit cf login --domain mail.example.com`，在终端隐藏输入 Token，或选择从权限 `600` 的私密文件导入。初次尚无已安装配置时，也可用 `--config node.json` 自动取出全部证书域名；该步骤无需提前补齐 ACME 邮箱。
3. 管理器读取最接近域名的可访问 Zone 和该域名的 TXT 记录权限；成功才以 `0600` 保存到 `/etc/vpskit/cloudflare-token`。失败不会覆盖旧 Token。

自动化入口：

```sh
./vpskit-linux-amd64 cf login --config node.json --token-file /root/private/cloudflare-token
./vpskit-linux-amd64 cf status --config node.json
./vpskit-linux-amd64 install --config node.json --core-file /root/sing-box
```

Token 无需放进命令参数值、配置 JSON 或源码。`--token-file` 仍可直接用于 `install/apply`；会先验证可读取目标 Zone 与 DNS，文件拒绝符号链接、超限内容和非私密 Unix 权限。

## 配置、签发与续期

- `configure` 自动复用已保存且检查通过的 Token；凭据缺失或检查失败时提示重新输入或导入。`cf login` 则显式更换凭据，在线检查失败时保留旧值。
- 首次配置仍需真实 ACME 联系邮箱和 `certificate_mode: cloudflare`。证书有效且余期超过 30 天时复用；否则执行 DNS01，按原有配置事务签发、应用、导出，失败按现有机制回滚。
- 登录检查只有 GET 请求，**不能证明 DNS Edit 已可用**。真正的写权限在 DNS01 创建 TXT 时验证；只读 Token 可能通过登录检查但无法签发。界面明确区分这一边界。
- ACME 只创建挑战 TXT 并清理本次创建的记录；不改网站 A、AAAA、代理开关或其它 TXT。Cloudflare 橙云域名可以用作证书名称，客户端仍连接配置中的公网直连地址和 NAT 端口。
- 定时续期无需重新输入 Token；Token 撤销、到期或权限变更后需重新登录。真实 Cloudflare/ACME 签发续期仍须目标 VPS 验收。

## 本机退出

`vpskit cf logout` 只移除本机保存的 Token，保留证书和 ACME 账户。不向 Cloudflare 撤销 Token；需要彻底撤销时在控制台删除。退出后自动续期前必须重新授权。存在待恢复配置事务时，先执行 `vpskit recover` 再管理授权，避免凭据被事务恢复覆盖。

## Dun 对齐范围与 OAuth

Dun 的 `cfLogin/cfAsk/cfWrite` 采用首次输入、在线检查、私密保存和后续复用；GBOX 对齐该流程，使用限定 Zone 的 API Token。已有 DNS01、证书续期和导出机制继续沿用。

浏览器 OAuth 尚未实现。Cloudflare 的第三方 CLI 客户端要求先注册自己的客户端及回调，采用 Authorization Code + PKCE (`S256`、客户端认证 `none`)；支持的 DNS scopes 以官方 `/oauth/scopes` 为准。自建第三方客户端不支持 Device Authorization，不能借用 Wrangler 的客户端 ID 代替 GBOX 注册。

参考：

- https://github.com/byJoey/dun/blob/b59a86cc4d8b4173872b33688f120541df5bdd25/cf.go
- https://developers.cloudflare.com/fundamentals/api/get-started/create-token/
- https://developers.cloudflare.com/fundamentals/oauth/create-an-oauth-client/

测试使用本机 Cloudflare 替身，覆盖 Zone 发现、只读检查、拒绝错误权限和输入、凭据复用与替换失败保留、文件生命周期、服务端错误脱敏。生产 DNS 未修改，未宣称已完成真实授权或签发。
