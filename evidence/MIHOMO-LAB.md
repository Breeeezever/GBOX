# Mihomo 回环验收修正

2026-12-03，Mihomo 1.19.34，Windows amd64。原失败日志保留在 mihomo-interop.jsonl；修正后证据另存，原记录不删除。

## 两个可复现原因

1. `hub/executor/executor.go` 的 ApplyConfig 在 updateListeners 之后执行 provider 初始化与 GC，最后才调用 tunnel.OnRunning。`tunnel/tunnel.go` 在启动阶段是 Suspend/Inner 状态。旧测试只等待 TCP 监听即可，偶发在转发引擎可用前发送请求。现在使用独立 loopback DIRECT echo 等待真实转发就绪；待测协议仍只发一次请求，不重试隐藏协议错误。
2. `adapter/outbound/hysteria2.go` 的 NewHysteria2 在解析配置时调用 ca.GetTLSConfig，持有当时的 RootCAs 指针。随后 ApplyConfig 的 ca.ResetCertificate 替换全局池，再处理 `tls.custom-certifactes`，旧 HY2 实例没有拿到该私有测试 CA。字段确实存在且拼写如此，但不足以完成本用例的初始 HY2 私有 CA 信任。

## 测试中的信任方式

测试为 WS/HY2 设置临时根证书 DER 的 SHA256 `fingerprint`。它是证书指纹，和 `client-fingerprint` 浏览器握手指纹不同。`component/ca/fingerprint.go` 的原生 verifier 在匹配非叶子证书时，以匹配根构造证书池，继续验证叶子签名、证书链、有效期及 DNSName。服务端测试链包含临时根。

新增两个真实 HY2 反向用例：错误根指纹必须报 certificate fingerprints do not match；正确根但错误 SNI 必须报域名不匹配。没有设置 skip-cert-verify、没有向 Windows 安装 CA。生产导出不添加测试 pin，仍由公共/系统 CA 验证 ACME 证书。

修正后对 sing-box 四协议和 Mihomo 三协议连续运行三轮全部通过；两项 HY2 证书反向检查也三轮通过。该证据仍仅为 Windows loopback，不替代 Linux、公网、CDN 或长期运行测试。

## 上游依据

通过 GitHub 官方 API 只读核对的固定 tag：

- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/hysteria2.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/config.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/fingerprint.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go
- https://github.com/MetaCubeX/mihomo/blob/v1.19.34/tunnel/tunnel.go

上游 Hysteria2Option.HopInterval 为 string，客户端导出也改为秒数字符串；原生配置检查同时覆盖 hopping 与 salamander 字段。
