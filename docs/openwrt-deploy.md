# OpenWrt / iStoreOS 部署

RDGWLite 的 OpenWrt 包同时安装网关服务和 LuCI 管理页面。设备需使用 `opkg`，并有足够存储运行 Go 网关及 SQLite 状态库。

## 1. 下载并安装

先在路由器上查看架构：

```sh
opkg print-architecture
```

从 [GitHub Releases](https://github.com/ituff/RDGWLite/releases) 下载对应架构的 `luci-app-rdgwlite_*.ipk` 和 `SHA256SUMS`。发布包提供 `x86_64`、`aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72`、`aarch64_cortex-a76`。核对下载文件的哈希值后安装：

```sh
grep 'luci-app-rdgwlite_<版本>_<架构>.ipk' SHA256SUMS | sha256sum -c -
opkg install /tmp/luci-app-rdgwlite_<版本>_<架构>.ipk
```

安装会重启 `rpcd` 以注册 LuCI 页面，浏览器会话可能短暂中断。重新登录 LuCI，打开 **服务 → RDGWLite**。

## 2. 配置网关和 TLS

在 **网关设置** 中填写客户端使用的完整域名、路由器上的监听地址和 HTTPS 端口。监听地址应是客户端能经 LAN 或 VPN 到达的接口地址。配置 TLS 后启用网关并保存应用。

- **PEM 文件**：导入完整证书链和与域名匹配的私钥。使用私有 CA 时，Windows 客户端也必须信任对应根证书。
- **HTTP-01**：公网 DNS 必须指向网关入口，入站 TCP 80 必须转发到页面配置的 HTTP-01 端口。
- **Cloudflare DNS-01**：适合不能开放 TCP 80 的网关。填写该域名所在区域的 Zone ID，并在 HTTPS LuCI 中保存仅对该区域具有 DNS Edit 权限的 API Token。签发和续期通过出站 HTTPS 完成。

部署在内网或 VPN 时，可使用 PEM 或 DNS-01；外部客户端必须能解析网关域名并到达 HTTPS 监听端口。

## 3. 创建用户、登记目标并授权

在 **用户管理** 中创建网关账号。网关账号只用于连接 RDGWLite，不是目标 Windows 账号。随后在路由器 SSH 中登记目标并授予用户访问权：

```sh
rdgwlite-openwrt target add pc01 --name pc01.example.net --address 192.0.2.11:3389
rdgwlite-openwrt access grant --user alice --target pc01
rdgwlite-openwrt health
rdgwlite-openwrt doctor --probe
rdgwlite-openwrt rdp export pc01 > pc01.rdp
```

将示例主机名和地址换成实际目标。目标必须允许网关访问其 RDP 端口。`--name` 是客户端使用的目标地址，`--address` 是网关实际拨号的地址；DNS 目标请配置允许的网络范围。也可以在 LuCI 中开启设备白名单，限定可用目标。

把导出的 `.rdp` 文件交给用户。Windows 远程桌面会分别提示网关账号和目标 Windows 账号。

## 4. 查看状态和更新

LuCI 的 **运行状态** 页面可查看和断开活动会话；**访问日志**记录认证、授权、目标连接和会话关闭事件。浏览器会将日志中的公网来源 IP 发送至 ipwho.is，以异步查询大致来源地；内网和常见保留地址不发送，查询结果仅供参考。

`0.1.6` 及更早版本的内置更新检查无法识别新的安装包文件名，请从 [GitHub Release](https://github.com/ituff/RDGWLite/releases) 下载对应架构的 `.ipk` 并手动安装一次。历史版本的文件名可能带有 `-5` 等修订后缀，请以 Release 附件中的实际名称为准。

升级前确认设备架构和当前配置。备份 `/etc/config/rdgwlite` 与 `/etc/rdgwlite` 中的数据、凭据密钥和证书；私钥及 Cloudflare Token 应按秘密材料保护。防火墙、路由及端口转发由设备管理员配置。

## 构建安装包

源码构建说明和包生成器位于 [`openwrt/README.md`](../openwrt/README.md)。
