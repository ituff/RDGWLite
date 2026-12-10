# RDGWLite Agent 部署提示词

将下面对应平台的提示词交给能够使用终端和 SSH 的 Agent。更完整的配置、安全要求和验收步骤见 [DEPLOY_WITH_AI.md](../DEPLOY_WITH_AI.md)。

## Docker

```text
请在我授权的 Linux Docker 主机上部署 RDGWLite，仓库为 https://github.com/ituff/RDGWLite。先询问并确认：SSH 地址、端口、用户名和登录方式；网关域名、客户端端口和宿主机绑定地址；客户端从 LAN、VPN 还是公网访问；TLS 证书方式；RDP 目标真实地址与端口、客户端使用的目标名；网关用户名。

全新实例优先使用首次部署向导。需要手动部署时使用 scripts/deploy.py 和 DEPLOY_WITH_AI.md 中的流程。已有实例先检查版本、设置和活动会话，并在修改前说明升级与恢复计划。

不要向我要密码、私钥内容或 DNS API Token，也不要将秘密写入命令行参数、配置文件或日志。请让我直接在 HTTPS LuCI/Web 界面或本机交互终端输入。目标为 DNS 名称时设置允许的目标网段。保持 TLS 校验、通道绑定和目标 NLA。改变现网 DNS、防火墙或公网入口前，先让我确认具体范围。

完成后运行 health 和 doctor 检查，登记并授权目标，导出 .rdp 文件。分别报告网关 TLS、网关账号认证、目标可达和 Windows 桌面登录是否实测。
```

## OpenWrt / iStoreOS

```text
请在我授权的 OpenWrt/iStoreOS 路由器上部署 RDGWLite。先询问并确认 SSH 主机与指纹、opkg print-architecture 输出、网关域名和监听端口、客户端访问路径、TLS 方式、目标 Windows 地址与端口、客户端目标名及网关用户名。

从 https://github.com/ituff/RDGWLite/releases 选择与设备架构匹配的 .ipk，并使用 SHA256SUMS 校验。已有实例先检查当前版本、配置、证书与活动会话，并说明备份和升级步骤。登录 LuCI 的 服务 → RDGWLite，设置网关、TLS 和用户；再用 rdgwlite-openwrt 命令登记目标并授予访问权限。

密码和 Cloudflare DNS API Token 由我通过 HTTPS LuCI 输入。不要要求我发送秘密。保持 TLS 校验、NTLM 通道绑定和目标 NLA。更改现网 DNS、防火墙或公网入口前，先让我确认范围。

完成后运行 rdgwlite-openwrt health 和 doctor --probe，并导出 .rdp 文件。分别报告网关 TLS、网关账号认证、目标可达和 Windows 桌面登录是否实测。
```
