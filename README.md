# RDGWLite 0.1.0-rc.5

[中文](#中文) · [English](#english) · [Releases](https://github.com/ituff/RDGWLite/releases) · [GPLv3](LICENSE)

[中文 Agent 提示词](#中文-agent-部署提示词) · [English Agent prompt](#agent-deployment-prompt)

## 中文

RDGWLite 是轻量的远程桌面网关。Windows 原生远程桌面客户端可通过一个 HTTPS 网关连接已登记的内网 Windows 主机。网关先用独立账号做 NTLMv2 认证，再按用户或组检查目标授权。目标主机仍使用自己的 Windows 账号和 NLA。

- 支持 TLS 上的 RDGHTTP 双通道和 WebSocket，默认验证 TLS 通道绑定与 NTLM MIC。
- 提供 Docker 镜像，以及网关和管理界面合一的 OpenWrt/iStoreOS LuCI 安装包。
- LuCI 按页签管理网关、用户、活动会话、目标设备白名单、访问日志和关于/更新；支持断开会话与在线升级。
- 支持手动 PEM 证书、Let’s Encrypt HTTP-01，以及 LuCI 中无需开放 80 端口的 Cloudflare DNS-01 自动签发和续期。
- 账号、目标和授权保存在 SQLite。网关凭据使用单独的密钥加密。账号、成员及授权变更提交后对新会话生效。

## OpenWrt 和 iStoreOS

在使用 `opkg` 的设备上，运行 `opkg print-architecture`，从 [GitHub Releases](https://github.com/ituff/RDGWLite/releases) 下载架构匹配的 `.ipk`，对照 `SHA256SUMS` 校验后安装。例如本项目的 x86_64 包可这样安装。

```sh
opkg install /tmp/luci-app-rdgwlite_0.1.0-rc.5-5_x86_64.ipk
```

重新登录 LuCI 后打开 **服务 → RDGWLite**，配置网关域名、监听地址、端口和 TLS，再启用网关。在页面创建网关用户，通过 CLI 登记目标并授权。

```sh
rdgwlite-openwrt target add pc01 --name pc01.example.net --address 192.0.2.11:3389
rdgwlite-openwrt access grant --user alice --target pc01
rdgwlite-openwrt doctor --probe
rdgwlite-openwrt rdp export pc01 > pc01.rdp
```

上例使用文档示例地址，部署时换成实际的目标地址。详细的 TLS、构建及安装步骤见 [OpenWrt 部署说明](openwrt/README.md)。

## Docker 部署

### 首次部署向导

全新安装可使用独立的 `compose.setup.yaml`。从包含向导的源码启动，Docker 会创建数据卷，RDGWLite 会生成凭据加密密钥和本地管理证书。

```bash
docker compose -f compose.setup.yaml up -d --build
docker compose -f compose.setup.yaml logs gateway
```

访问 `https://127.0.0.1:9443/`，核对本地自签证书的 SHA-256 指纹与日志中的 `certificate_sha256`，然后输入同一条启动日志中的 `setup_code`。远程 Docker 主机可通过 `ssh -N -L 9443:127.0.0.1:9443 USER@DOCKER_HOST` 连接，再用本地浏览器访问。

向导依次填写网关域名和客户端端口、TLS（导入 PEM、HTTP-01 或 Cloudflare DNS-01）、访问策略与会话限制、首个管理员、可选的 RDP 目标及授权，最后确认并启动。证书、账号和配置保存在 Docker 数据卷内。完成后安装口令失效，原管理地址进入管理员登录页。使用 ACME 时，可在本地控制台查看签发状态。后续重启或升级继续使用 `-f compose.setup.yaml`。

宿主机的网卡和端口映射在容器启动时确定。需要调整时，可在启动前设置以下变量。

| 参数 | 默认值 |
| --- | --- |
| `RDGWLITE_BIND_IP` 网关宿主机绑定地址 | `127.0.0.1` |
| `RDGWLITE_HTTPS_PORT` 宿主机 HTTPS 端口 | `443` |
| `RDGWLITE_UDP_PORT` 宿主机 UDP 端口 | `3391`，向导内默认关闭 UDP |
| `RDGWLITE_SETUP_HTTP_PORT` 宿主机 HTTP-01 端口 | `80` |
| `RDGWLITE_ADMIN_BIND_IP` 管理界面绑定地址 | `127.0.0.1` |
| `RDGWLITE_ADMIN_PORT` 宿主机管理端口 | `9443` |

HTTP-01 需要公网 TCP 80 能到达宿主机配置的 HTTP-01 端口。使用手动证书或 DNS-01 时，改用空闲的 `RDGWLITE_SETUP_HTTP_PORT` 可避开宿主机 TCP 80 冲突。

### 使用 Compose 手动部署

希望由 AI Agent 收集配置、通过 SSH 自动部署并导出 `.rdp` 时，使用 [AI 部署指南](DEPLOY_WITH_AI.md)。

从 GitHub Container Registry 拉取预构建镜像时，Docker 会按主机架构选用 `linux/amd64` 或 `linux/arm64`。

```sh
docker pull ghcr.io/ituff/rdgwlite:v0.1.0-rc.5
```

[GitHub Releases](https://github.com/ituff/RDGWLite/releases) 也提供两种架构的 Docker 镜像归档。离线使用时，下载与主机架构匹配的文件，用 `docker load -i rdgwlite-v0.1.0-rc.5-linux-amd64.tar.gz` 导入。按下文准备 `.env`、数据目录和证书，再在 `.env` 中设置 `RDGWLITE_IMAGE=ghcr.io/ituff/rdgwlite:v0.1.0-rc.5`，执行 `docker compose up -d --no-build --pull never`。

准备 Linux x86_64 或 ARM64、Docker Compose、客户端可解析的网关域名，以及具有受信证书、启用 NLA 的内网 Windows 目标。先检出对应版本，再复制 `.env.example` 成 `.env`。设置 `RDGWLITE_GATEWAY` 为网关域名，`RDGWLITE_BIND_IP` 为提供服务的 LAN 或 VPN 地址，`RDGWLITE_HTTPS_PORT` 为客户端连接的端口。Compose 默认绑定宿主机回环地址。

```bash
cp -n .env.example .env
sudo install -d -m 0700 -o 1001 -g 1001 state
sudo install -d -m 0755 secrets certs
sudo sh -c 'umask 077; set -C; openssl rand 32 > secrets/credential.key'
sudo chown 1001:1001 secrets/credential.key
sudo install -o 1001 -g 1001 -m 0644 /path/to/fullchain.pem certs/fullchain.pem
sudo install -o 1001 -g 1001 -m 0600 /path/to/privkey.pem certs/privkey.pem
docker compose config --quiet
docker compose build
docker compose up -d
docker compose exec gateway rdgwlite health
```

如果使用已拉取或已导入的 Release 镜像，将 `docker compose build` 和 `docker compose up -d` 两行替换为 `docker compose up -d --no-build --pull never`，并确保 `.env` 已设置正确的 `RDGWLITE_IMAGE`。

使用私有 CA 时，把公有信任链文件放入 `certs/ca.pem`，在 `.env` 中设置 `RDGWLITE_CA_FILE=/certs/ca.pem`，并由客户端管理员将相应根证书配置到 Windows 信任库。把新证书和私钥写入挂载目录中的临时文件，再逐个原子重命名为最终文件。网关约每两秒检查一次。两者暂时不匹配时会记录告警，继续使用仍有效且已验证的旧证书。

### Web 管理界面

从包含管理界面的源码构建，并用 `compose.admin.yaml` 启用。已有网关用户可直接提升为首个管理员，新部署先执行 `user add admin`。

```bash
docker compose -f compose.yaml -f compose.admin.yaml up -d --build
docker compose -f compose.yaml -f compose.admin.yaml exec gateway rdgwlite user admin admin
```

打开 `https://<网关域名>:9443/`，使用该网关用户的现有密码登录。管理端口复用网关域名的 TLS 证书，默认仅绑定宿主机的 `127.0.0.1`。通过 LAN 或 VPN 管理时，用 `RDGWLITE_ADMIN_BIND_IP` 指定宿主机的管理地址，可用 `RDGWLITE_ADMIN_PORT` 修改外部端口。与 HTTP-01 或 UDP 配合时，在同一条 Compose 命令中保留所有对应的 `-f` 参数。

**用户管理** 支持新增账号、改密、解锁及授予或撤销管理员权限。网页操作会保留至少一个已启用的管理员账号。主机操作员可以用 `user admin NAME`、`user unlock NAME` 或 `user unadmin NAME` 恢复或调整访问。网关账户的密码失败锁定规则也适用于网页登录。

网页支持登记目标、用户组授权、导出 RDP、设备白名单、会话空闲超时、状态查看、断开会话及访问日志。保存的目标模式、白名单和空闲超时随数据卷保留。

在 **网关设置 → 编辑部署设置** 中可以修改网关域名、客户端 HTTPS 和 UDP 端口、NTLM 通道绑定，以及 TLS 证书和 ACME 参数。保存会重载网关并断开活动会话。已保存的部署设置优先于相应的环境变量。Docker 宿主机的 IP 绑定及端口映射由 Compose 决定。启用 UDP 或 HTTP-01 前需发布对应端口。更换域名或等待证书签发时，可通过 SSH 转发访问服务器回环地址上的 HTTPS 管理端口。回环入口使用数据卷中的本地管理证书。

### UDP 侧通道

UDP 默认关闭。使用包含 UDP 支持的构建，在 `.env` 中设置 `RDGWLITE_UDP_PORT=43391`，再用 `docker compose -f compose.yaml -f compose.udp.yaml up -d --build` 启动。启用了内置 HTTP-01 时，在同一命令中也加上 `-f compose.acme.yaml`。UDP 配置文件默认发布 UDP 3391，宿主机端口可自定义。

客户端通过现有 HTTPS 网关配置建立主通道，再从网关的 `HTTP_CHANNEL_RESPONSE` 获取 UDP 端口和认证 Cookie。现有 `.rdp` 文件可继续使用。客户端须能访问网关的 UDP 端口，网关须能访问目标 RDP 服务的 UDP 端口。原生部署可通过 `RDGWLITE_UDP_LISTEN_PORT` 单独指定本地监听端口，省略时使用公告端口。`health` 的 `udp_port` 字段显示下发的端口，`0` 表示关闭。 [微软 RD Gateway 协议](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsgu/7de58876-5946-43c4-9a8d-aa24fad57656)

## 账号与目标

```bash
docker compose exec gateway rdgwlite user add alice
docker compose exec gateway rdgwlite target add pc01 \
  --name pc01.corp.example --address 10.20.30.11:3389
docker compose exec gateway rdgwlite access grant --user alice --target pc01
docker compose exec -T gateway rdgwlite rdp export pc01 > pc01.rdp
docker compose exec gateway rdgwlite doctor
```

`--name` 是客户端地址，`--address` 是网关拨号端点。DNS 拨号端点必须设置 `--networks`，指定逗号分隔的允许 CIDR。登记和使用时都校验全部 DNS 应答，拨号使用已校验的 IP。请求端口默认为 3389，可用 `--port` 指定目标接受的客户端端口。目标可将该端口映射到 `--address` 中管理员指定的实际端口。普通 `doctor` 验证配置、SQLite、证书、RDGHTTP 入口和目标解析。加 `--probe` 才拨号探测目标。

组授权使用 `group add operators`、`group member add operators alice` 和 `access grant --group operators --target pc01`。密码通过交互式终端输入。使用 `user passwd alice` 轮换网关密码，使用 `user disable alice` 撤销新会话访问权限。现有隧道可以用 `session list` 查看，用 `session terminate ID` 或 `session terminate --user alice` 中止。目标主机上的 Windows 会话由目标策略处理。

从一次网关密码错误起的 10 分钟内，同一账号累计输错 5 次便锁定 15 分钟。成功认证会清除失败次数。锁定期间的新登录统一得到认证失败，重复尝试不会延长锁定。已建立的远程桌面会话可以继续使用。锁定状态保存在 SQLite 中，重启后仍有效。管理员可用 `user list` 查看 `locked_until`（UTC），用 `user unlock alice` 提前解锁。轮换密码也会清除锁定。手动禁用的账号仍需 `user enable alice` 才能恢复。

新增账号或改密时，网关密码须为 8–32 个 UTF-16 字符单位，不含控制字符。

Windows 用户打开导出的 `.rdp`，或在远程桌面客户端中手动设置网关和目标。关闭网关凭据复用。网关提示输入 RDGWLite 账号，目标提示输入独立的 Windows 账号。在企业阻断出站 NTLM 的环境中，需按所在组织策略确认网关认证可用性。公开兼容性声明以实机通过的版本为准。

导出的 `.rdp` 默认关闭剪贴板和驱动器重定向。需要共享时，在 `mstsc` 的 **本地资源** 中勾选剪贴板，并在 **详细信息** 中选择具体驱动器，再保存配置并重新连接。若打开 `.rdp` 时出现连接安全对话框，也要在该对话框中勾选要共享的资源。远程 Windows 主机的组策略仍可限制重定向。 [Windows 远程桌面连接安全提示](https://learn.microsoft.com/en-gb/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings)

### 内网直连模式

在 Compose 的 `.env` 中设置 `RDGWLITE_TARGET_MODE=direct`，重建网关容器。启用后，已通过网关认证的用户可在 Windows 远程桌面客户端直接填写网关可达的内网 IP 或主机名，默认使用 3389，也可填写 `主机:端口`。已登记的别名也可使用。此模式适用于允许所有网关用户访问所有内网 RDP 目标的环境。

直连模式支持私有 IPv4、IPv6 ULA 和共享地址空间。网关检查 DNS 应答并核对双方的 RDP 初始协商。默认的 `registered` 模式按已登记目标及其授权表判定。`health` 的 `target_mode` 字段显示当前模式。

## 内置 ACME

文件证书模式是默认值。启用 HTTP-01 时，令公开 DNS 指向网关入口，同时验证所有公布的 A 与 AAAA 记录均可到达对应入口。公网 TCP 80 必须到达容器 HTTP 验证监听。网关在 TCP 443 直接终止 TLS。先在 staging 签发，将 staging 信任链配置给网关与隔离测试客户端。每个目录的账户和证书缓存保存在 `state/acme-staging` 或 `state/acme-production`。生产签发前确认 CA 条款并明确设置 `RDGWLITE_ACME_ACCEPT_TERMS=true`。如果无法对外开放 80，可由外部 ACME 客户端执行 DNS-01，再按文件证书方式挂载。

```bash
docker compose -f compose.yaml -f compose.acme.yaml config --quiet
docker compose -f compose.yaml -f compose.acme.yaml up -d
docker compose -f compose.yaml -f compose.acme.yaml exec gateway rdgwlite health
```

Compose 用 `health --live` 检查进程，普通 `health` 同时检查证书是否有效、数据库连接和是否正在排空。签发、换证和到期状态可通过 JSON 日志及健康输出检查。TLS 文件模式日志包含失败原因和生效的到期时间。

## 中文 Agent 部署提示词

```text
请按 https://github.com/ituff/RDGWLite 的 DEPLOY_WITH_AI.md 在我授权的设备上部署 RDGWLite。先确认使用 Docker 还是 OpenWrt/iStoreOS、SSH 地址和登录方式、网关域名和监听端口、TLS 方式、客户端访问路径、允许的 RDP 目标地址与端口，以及网关用户名。

Docker 使用 scripts/deploy.py 的 prepare、account 和 finish。OpenWrt 按 opkg 架构选取 Release 包并核验 SHA256，在 LuCI 配置 TLS 和账号，再用 rdgwlite-openwrt 登记目标和授权。密码或 DNS API Token 由我在本机交互终端或 HTTPS LuCI 输入。已有实例先检查配置和活动会话；变更 DNS、防火墙或公网入口前先确认范围。

执行 health、doctor --probe 和客户端 TLS 检查，导出可用的 .rdp 文件，报告网关认证、目标可达性和 Windows 桌面登录分别是否实测。
```

## 作者和许可

Copyright © 2026 [ituff](https://github.com/ituff)。项目按 [GNU GPL v3.0](LICENSE) 发布，SPDX 标识为 `GPL-3.0-only`。第三方依赖的许可见 [THIRD-PARTY.md](THIRD-PARTY.md)。

## English

RDGWLite is a lightweight Remote Desktop Gateway. Windows Remote Desktop connects over HTTPS to the gateway, which authenticates a separate local gateway account over NTLMv2 and checks its permission to reach the registered Windows target. The Windows host still handles its own credentials and Network Level Authentication (NLA).

- Supports dual-channel RDGHTTP and WebSocket over TLS, with channel binding and NTLM message integrity enabled by default.
- Ships as a Docker image and as an OpenWrt/iStoreOS package with LuCI.
- Supports PEM certificates, Let’s Encrypt HTTP-01 and Cloudflare DNS-01 in LuCI for automatic issuance and renewal without inbound port 80.
- Stores accounts, targets and grants in SQLite, with gateway credentials encrypted using a separate key.

### Deploy with Docker

#### First-run setup wizard

For a new instance, run `docker compose -f compose.setup.yaml up -d --build` and read its startup log with `docker compose -f compose.setup.yaml logs gateway`. Open `https://127.0.0.1:9443/`, match the local setup certificate to the logged `certificate_sha256` fingerprint, and enter the logged `setup_code`. For a remote Docker host, forward the loopback port over SSH.

The wizard configures the gateway hostname and client ports, TLS (PEM, HTTP-01, or Cloudflare DNS-01), access policy, session limits, the first administrator, and an optional registered target and grant. On completion, the setup code expires and the URL opens the administrator console. Keep using `compose.setup.yaml` to restart or upgrade the instance. Docker host bind addresses and port mappings are set before startup through the Compose environment.

#### Manual Compose deployment

Use Docker Compose on Linux x86_64 or ARM64. Clone the release tag, create `.env` from the example, and set `RDGWLITE_GATEWAY`, `RDGWLITE_BIND_IP`, and `RDGWLITE_HTTPS_PORT` for the client-facing domain, host address and port. For LAN or VPN access, bind to a host address reachable by those clients.

```sh
git clone --branch v0.1.0-rc.5 https://github.com/ituff/RDGWLite.git
cd RDGWLite
cp .env.example .env
sudo install -d -m 0700 -o 1001 -g 1001 state
sudo install -d -m 0755 certs secrets
sudo sh -c 'umask 077; set -C; openssl rand 32 > secrets/credential.key'
sudo chown 1001:1001 secrets/credential.key
sudo install -o 1001 -g 1001 -m 0644 /path/to/fullchain.pem certs/fullchain.pem
sudo install -o 1001 -g 1001 -m 0600 /path/to/privkey.pem certs/privkey.pem
docker compose build
docker compose up -d
docker compose exec gateway rdgwlite health
```

To use the [prebuilt image](https://github.com/ituff/RDGWLite/pkgs/container/rdgwlite), pull `ghcr.io/ituff/rdgwlite:v0.1.0-rc.5` or import the matching archive from [GitHub Releases](https://github.com/ituff/RDGWLite/releases) with `docker load -i <archive>`. Set `RDGWLITE_IMAGE=ghcr.io/ituff/rdgwlite:v0.1.0-rc.5` in `.env` and start with `docker compose up -d --no-build --pull never`.

For built-in HTTP-01, use `docker compose -f compose.yaml -f compose.acme.yaml up -d` with a public DNS name and TCP 80 reaching the gateway. Set `RDGWLITE_ACME_EMAIL` and accept the CA terms via `RDGWLITE_ACME_ACCEPT_TERMS=true`. To test with `RDGWLITE_ACME_DIRECTORY=staging`, make the staging CA trusted by the gateway via `RDGWLITE_CA_FILE` and by the test client before switching to production. Certificate-file deployments can use an external ACME client to renew certificates.

UDP is opt-in. With a build that includes UDP support, set `RDGWLITE_UDP_PORT` in `.env` and run `docker compose -f compose.yaml -f compose.udp.yaml up -d --build`. The overlay defaults to UDP 3391. Include `-f compose.acme.yaml` in the same command for built-in HTTP-01. Clients learn the UDP port and receive an authentication cookie through the existing HTTPS gateway connection. Allow that UDP port from clients to the gateway, and allow the target's RDP UDP port from the gateway. Native deployments can set `RDGWLITE_UDP_LISTEN_PORT` if the listening port differs from the advertised port. `health` reports the advertised port as `udp_port`, or `0` when disabled. [Microsoft RD Gateway protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsgu/7de58876-5946-43c4-9a8d-aa24fad57656)

### Web administration

Build from source and enable the optional administration overlay. For a new installation, run `user add admin` before granting the administrator role. Any existing gateway account can be granted the role.

```sh
docker compose -f compose.yaml -f compose.admin.yaml up -d --build
docker compose -f compose.yaml -f compose.admin.yaml exec gateway rdgwlite user admin admin
```

Sign in at `https://<gateway-hostname>:9443/` with the gateway account's existing password. The administration listener uses the gateway certificate and defaults to the Docker host's loopback address. Set `RDGWLITE_ADMIN_BIND_IP` to a LAN or VPN interface address for remote administration and `RDGWLITE_ADMIN_PORT` to change the host port. Include any other overlays your instance uses in the same Compose command.

The web interface manages gateway users and administrator roles, registered targets, group and user grants, RDP export, the device allowlist, idle timeout, active sessions and audit logs. The deployment settings screen can also change the hostname, client HTTPS and UDP ports, TLS and ACME parameters, and NTLM channel binding. Saving deployment settings reloads the gateway and closes active sessions. Saved values persist in the state volume and take precedence over the corresponding environment variables. Compose controls host bind addresses and published ports.

### Accounts and targets

Create an account, register a destination, grant access, and export the client profile. Replace the example address with the Windows machine’s actual address.

```sh
docker compose exec gateway rdgwlite user add alice
docker compose exec gateway rdgwlite target add pc01 --name pc01.example.net --address 192.0.2.11:3389
docker compose exec gateway rdgwlite access grant --user alice --target pc01
docker compose exec gateway rdgwlite doctor --probe
docker compose exec -T gateway rdgwlite rdp export pc01 > pc01.rdp
```

### Deploy with OpenWrt or iStoreOS

On an `opkg`-based installation, run `opkg print-architecture` and download the matching `.ipk` from [GitHub Releases](https://github.com/ituff/RDGWLite/releases). Compare its SHA-256 digest with `SHA256SUMS` and install it on the router.

```sh
opkg install /tmp/luci-app-rdgwlite_0.1.0-rc.5-5_x86_64.ipk
```

Log back into LuCI and open **Services → RDGWLite**. Configure the gateway name, address, port and TLS, then enable the gateway and create a user. For Cloudflare DNS-01, enter the zone ID and save an API token scoped to DNS edit for that zone through HTTPS LuCI. Register targets and grant access with `rdgwlite-openwrt`.

```sh
rdgwlite-openwrt target add pc01 --name pc01.example.net --address 192.0.2.11:3389
rdgwlite-openwrt access grant --user alice --target pc01
rdgwlite-openwrt doctor --probe
rdgwlite-openwrt rdp export pc01 > pc01.rdp
```

Open the exported file in Windows Remote Desktop. Use the gateway account at the gateway prompt and the Windows account at the target prompt. See the [OpenWrt guide](openwrt/README.md) for certificate and storage details.

Exported `.rdp` profiles default to clipboard and drive redirection off. To share resources, select the clipboard and the specific drives under **Local Resources** in Remote Desktop Connection, save the profile, and reconnect. If a connection security dialog appears, select those resources there too. The remote Windows host can restrict redirection through Group Policy. [Windows Remote Desktop Connection security dialogs](https://learn.microsoft.com/en-gb/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings)

### Agent deployment prompt

```text
Deploy RDGWLite on a host that I authorize, following DEPLOY_WITH_AI.md in https://github.com/ituff/RDGWLite. First confirm Docker or OpenWrt/iStoreOS, the SSH host and authentication method, the gateway domain and port, the TLS mode, how clients will reach the gateway, and the approved RDP target and gateway username.

On Docker, use scripts/deploy.py with prepare, account, and finish. On OpenWrt, verify the release package checksum and opkg architecture, configure TLS and the gateway account in LuCI, then register and grant access to the target with rdgwlite-openwrt. I will enter passwords and DNS API tokens in my interactive terminal or HTTPS LuCI. Check existing deployments and active sessions before changes. Confirm the scope before changing DNS, firewalls, or public ingress.

Run the health and doctor --probe checks, verify client-side TLS, and deliver an .rdp file. Report gateway authentication, target reachability and Windows desktop login as separate results.
```

See the [bilingual Agent deployment guide](DEPLOY_WITH_AI.md) for the full handoff prompts.

### Author and license

Copyright © 2026 [ituff](https://github.com/ituff). RDGWLite is licensed under the [GNU General Public License v3.0](LICENSE), SPDX `GPL-3.0-only`. See [THIRD-PARTY.md](THIRD-PARTY.md) for dependency notices.
