# RDGWLite

RDGWLite 是轻量的远程桌面网关。Windows 远程桌面客户端通过加密的 HTTPS 连接到网关，再由网关按用户授权连接内网 Windows 主机。网关账号与 Windows 目标账号相互独立，目标主机继续使用自己的 NLA。

## 功能与特色

- **使用原生 Windows 远程桌面客户端**：通过 RD Gateway 协议转发 RDP，无需在目标 Windows 主机上安装专用客户端。
- **按用户控制访问**：网关账号可授予单个目标或用户组；可登记目标白名单、限制会话数并查看访问记录。
- **加密与身份保护**：TLS、NTLM 消息完整性和通道绑定默认开启。网关凭据单独加密保存，Windows 账号仍由目标主机验证。
- **适用于路由器或 Linux 主机**：OpenWrt/iStoreOS 提供 LuCI 管理；Docker 提供首次设置向导与可选 Web 管理界面。
- **证书自动化**：支持 PEM 证书、Let’s Encrypt HTTP-01 和 Cloudflare DNS-01；后两者可自动续期。
- **可选 RDP UDP 侧通道**：默认关闭，可在需要时为受支持的客户端启用。

## 工作原理

![RDGWLite 工作原理图](docs/architecture.svg)

客户端只连接网关入口。网关认证独立的 RDGWLite 账号，检查该账号对目标的授权，再向内网目标建立 RDP 连接。管理界面、目标和授权数据库只保存在网关。

## 部署与使用

- [OpenWrt / iStoreOS 部署](docs/openwrt-deploy.md)：安装 LuCI 软件包、设置 TLS、用户、目标与授权。
- [Docker 部署](docs/docker-deploy.md)：使用首次部署向导或手动 Compose 部署。
- [Agent 部署提示词](docs/agent-deploy-prompt.md)：交给能够使用终端和 SSH 的 Agent；完整安全和执行说明见 [DEPLOY_WITH_AI.md](DEPLOY_WITH_AI.md)。
- [Web 管理界面 Wiki](docs/wiki/web-console.md)：首次设置、用户、目标、会话、日志和部署设置。

目标示例：

```sh
rdgwlite-openwrt target add pc01 --name pc01.example.net --address 192.0.2.11:3389
rdgwlite-openwrt access grant --user alice --target pc01
rdgwlite-openwrt rdp export pc01 > pc01.rdp
```

把导出的 `.rdp` 文件交给用户，在 Windows 远程桌面中打开。分别输入网关账号和目标 Windows 账号。

## 获取发布版本

从 [GitHub Releases](https://github.com/ituff/RDGWLite/releases) 下载 OpenWrt `.ipk` 或 Docker 离线归档，也可从 GHCR 拉取多架构镜像：

```sh
docker pull ghcr.io/ituff/rdgwlite:v0.1.0-rc.5
```

OpenWrt 安装包和 Docker 归档的 SHA-256 校验值在 Release 的 `SHA256SUMS` 中。镜像支持 `linux/amd64` 与 `linux/arm64`。

## English

RDGWLite is a lightweight Remote Desktop Gateway. The native Windows Remote Desktop client connects to an HTTPS gateway, which authenticates a separate RDGWLite account, checks its target permissions, and opens an RDP connection to an internal Windows host. The target keeps its own Windows credentials and NLA.

Highlights include per-user and group grants, registered targets and allowlists, session and audit views, TLS channel binding, optional UDP transport, and PEM or ACME certificate management. Deploy it on OpenWrt/iStoreOS with LuCI or on Linux with Docker. Docker includes a first-run setup wizard and an optional web administration console.

- [OpenWrt / iStoreOS deployment](docs/openwrt-deploy.md)
- [Docker deployment](docs/docker-deploy.md)
- [Agent deployment prompt](docs/agent-deploy-prompt.md)
- [Web console wiki](docs/wiki/web-console.md)
- [Releases and checksums](https://github.com/ituff/RDGWLite/releases)

## License

Copyright © 2026 [ituff](https://github.com/ituff). Licensed under [GNU GPL v3.0](LICENSE), SPDX `GPL-3.0-only`. Third-party notices are in [THIRD-PARTY.md](THIRD-PARTY.md).
