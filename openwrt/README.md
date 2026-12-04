# RDGWLite for OpenWrt 和 iStoreOS

`luci-app-rdgwlite` 安装原生网关服务和 LuCI 页面。当前构建脚本生成供 `opkg` 使用的 `.ipk`，适用于 x86_64，也可以按设备的 `opkg print-architecture` 输出构建 ARM64 变体。

```sh
python3 openwrt/build-ipk.py
```

构建机需要 Python 3 和 Go 1.26 或更新版本。用 `--architecture` 选择设备架构，用 `--version` 指定网关版本号，例如 `0.1.0-rc.2`。版本标签的 [GitHub Release](https://github.com/ituff/RDGWLite/releases) 提供 `x86_64`、`aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72` 和 `aarch64_cortex-a76` 安装包及 `SHA256SUMS`。

将安装包上传到路由器后，通过 LuCI 软件包页面安装，或在 SSH 里执行 `opkg install /tmp/luci-app-rdgwlite_0.1.0-rc.2-1_x86_64.ipk`。安装会重启 `rpcd` 以注册管理接口，LuCI 连接可能短暂中断。重新登录 LuCI 后打开 **服务 → RDGWLite**。

1. 输入网关完整域名和 HTTPS 监听端口，通常用 `8443`。有端口转发时，可以把客户端端口设为 `443`，并把该端口转发到选定的本地端口。监听地址可以填写路由器的 LAN 或 VPN IP。
2. 手动模式下，先保存并应用网关域名，再导入完整 PEM 证书链和未加密的 PEM 私钥。私有 CA 的证书可以随同导入，Windows 客户端也需要信任该 CA。开启网关并保存应用即可启动。替换运行中的证书后，点击 **重启网关** 应用。
3. 选择所需的自动签发方式，接受 Let’s Encrypt 服务条款，再启用网关并保存应用。RDGWLite 持久保存 ACME 缓存，自动续期后会在后续 TLS 连接上使用新证书。
   - **HTTP-01** 需要公开 DNS 指向入口，并把公网 TCP 80 转发到页面设置的本地 HTTP-01 端口。
   - **DNS-01** 适用于无法开放 TCP 80、内网或 VPN 网关。域名的公开 DNS 区域须托管在 Cloudflare。填写该区域的 Zone ID，通过 **保存或更换 Cloudflare API Token** 保存仅限该区域且具有 **Zone → DNS → Edit** 权限的 Token。签发和续期通过出站 HTTPS 完成。网关连接仍使用你设置的 HTTPS 端口。
4. 在 **网关用户** 区域新增用户、修改密码、启用、停用、解锁或删除。删除会同时清除该账号的直接授权和组成员资格。新建账号需要通过 CLI 授权才能访问已登记的目标。

   ```sh
   rdgwlite-openwrt target add pc01 --name pc01.corp.example --address 192.168.1.50:3389
   rdgwlite-openwrt access grant --user alice --target pc01
   rdgwlite-openwrt rdp export pc01
   ```

网关初始为停用，RDGWLite 使用独立服务账号。UCI 配置保存在 `/etc/config/rdgwlite`，SQLite、凭据密钥、证书和 Cloudflare Token 保存在 `/etc/rdgwlite`。通过 HTTPS 访问 LuCI，再输入证书私钥、用户密码或 API Token。用 `rdgwlite-openwrt health` 检查在线状态，用 `rdgwlite-openwrt doctor --probe` 检查网关和已登记目标。卸载保留数据目录，迁移或备份时另行保护凭据密钥、TLS 私钥和 API Token。防火墙和端口转发由路由器管理员配置。

## English

`luci-app-rdgwlite` installs the gateway daemon and the LuCI page. On an `opkg` system, use `opkg print-architecture` to select and verify the matching package from [GitHub Releases](https://github.com/ituff/RDGWLite/releases). Install it with `opkg install /tmp/<package>.ipk`. The install restarts `rpcd` to register the page, so log back in and open **Services → RDGWLite**.

1. Set the gateway hostname, bind address, and HTTPS port. When port forwarding changes the client-facing port, fill in the client port separately.
2. Select file TLS, HTTP-01, or DNS-01. With file TLS, apply the domain first, import the PEM chain and key, and restart the gateway when replacing a certificate. HTTP-01 needs public TCP 80 forwarded to the configured validation listener. DNS-01 uses a Cloudflare Zone ID and a zone-scoped DNS Edit token, and does not need inbound port 80.
3. Enable the gateway and create a gateway user. Use `rdgwlite-openwrt target add`, `access grant`, `doctor --probe` and `rdp export` as shown in the [README](../README.md#deploy-with-openwrt-or-istoreos).

The default state is disabled. Configuration lives in `/etc/config/rdgwlite` and persistent state in `/etc/rdgwlite`. Use HTTPS LuCI for credential entry and protect keys and API tokens in backups. To build locally, use `python3 openwrt/build-ipk.py --architecture <architecture>` with Python 3 and Go 1.26 or newer.
