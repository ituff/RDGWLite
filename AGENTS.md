# RDGWLite 项目约定

## 测试

默认将 RDGWLite 测试对象设为运行在 OpenWrt 上的网关。只有用户明确指定 Docker 或其他环境时，才以该环境为测试对象。

## 发布

- 新版本使用纯数字三段版本号，例如 `0.1.6`；Git 标签使用 `v` 前缀，例如 `v0.1.6`，不再使用 `rc` 等预发布后缀。
- OpenWrt 安装包直接使用产品版本号，不添加 `-5` 等包修订后缀；每次重新发布包都递增产品版本。保留对历史修订版安装包的兼容。
- 新版本使用 GitHub Actions 的 `Release RDGWLite` 工作流。通过 `workflow_dispatch` 输入新的版本标签（例如 `v0.1.6`），由 CI 创建 Git 标签、运行 CI、构建 GHCR 的 amd64/arm64 镜像及 OpenWrt/iStoreOS 包，最后创建 GitHub Release、上传离线归档并生成 `SHA256SUMS`。
- 不要在 GitHub Releases 页面预先手工创建同名 Release 或标签。手工推送新的 `v*` 标签也会触发同一工作流。
- 发布完成后再更新 README 和用户文档。README 保持产品功能简介；部署和管理步骤放在 `docs/`，Web 管理说明维护在 `docs/wiki/web-console.md`。
