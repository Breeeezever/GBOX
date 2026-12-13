# GBOX 仓库与发布

源码与发行源统一为 Breeeezever/GBOX。项目名称为 GBOX，当前 Go module、命令、状态目录和服务名前缀仍为 vpskit；重命名这些标识需要单独设计迁移。

## 源码发布检查（2026-12-03）

- 独立 checkout 重新运行 go test ./...，11 个包通过；设置了 CLI 测试二进制，未设置两个外部核心变量，因此本次不重复主报告中的真实核心验收。
- go vet ./... 退出 0。
- bootstrap.sh 与 scripts/release.sh 的 Bash 语法检查、bootstrap 离线帮助检查通过。安装、服务管理与网络规则没有在本机执行。
- 公开文件扫描未发现 GitHub Token、PEM 私钥或个人用户目录；测试生成的临时目录前缀脱敏记录见 ../evidence/PUBLICATION.md。

GitHub CI 的结果应以对应提交的 Actions 为准。历史核心实验及尚未执行的 Linux/公网验收见 ../TEST-REPORT.md。

## 发布版本

1. 修改版本并完成对应检查，确认 internal/model/model.go 的 Version。
2. 合并源码后推送匹配的标签，例如 v0.2.2。
3. Release workflow 运行普通测试、固定摘要的双核心真实回环、race、离线安装归档测试，构建 amd64/arm64 管理器，发布归档与 SHA256SUMS。
4. 下载该 Release 的归档复核校验清单，并在测试 VPS 上完成安装和重启验收。

bootstrap.sh 默认跟随本仓库稳定 Release，也可通过 GBOX_VERSION 固定版本。只推送源码不会自动生成发行包；首次 Release 发布前，安装入口会明确报错。

本地构建的发行包默认标为 `preview`。Release 工作流在匹配版本标签、提交和干净工作树时嵌入 `stable` 及完整 Git 提交。可用 `vpskit version --json` 核对身份。

管理器可通过 `vpskit update manager` 或在解压后的目录中执行 `sh ./install.sh update local` 预览更新。追加 `--yes` 执行。vpskit upgrade VERSION 仅更新 sing-box 核心。暂未实现管理器后台自动升级。
