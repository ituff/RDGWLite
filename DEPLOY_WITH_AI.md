# 用 AI Agent 部署 RDGWLite

[中文](#中文提示词) · [English](#english-prompts)

把对应平台的提示词交给能运行终端和 SSH 的 AI Agent。Docker 使用仓库附带的三阶段部署脚本。OpenWrt/iStoreOS 使用 Release 安装包、LuCI 和管理 CLI。

## 中文提示词

### Docker

```text
请在我授权的 Linux Docker 服务器上部署 RDGWLite，并交付可用的 .rdp 文件。仓库是 https://github.com/ituff/RDGWLite。具体运行方法见仓库 DEPLOY_WITH_AI.md 和 scripts/deploy.py。请先向我收集下面的信息，再执行部署。

1. SSH 管理地址或 IP、SSH 端口（默认 22）、SSH 用户名、登录方式。私钥由我现有的 SSH agent 或本地文件使用，只问路径。首次连接向我核对主机指纹。
2. 网关域名、网关 HTTPS 端口（默认 443）、服务器要绑定的本机 IP，以及客户端经内网、VPN 还是公网访问。SSH 地址与网关绑定 IP 可以不同。
3. 证书类型：如果已有证书，询问服务器上的 fullchain.pem、privkey.pem 路径，以及是否有私有 CA 根证书；如果选内置 ACME HTTP-01，询问联系邮箱、是否接受 CA 条款，并确认域名的公网 DNS 和入站 TCP 80 已就绪。内网且不能开 80 时，询问能否提供通过 DNS-01 等方式获得的 PEM 文件。
4. 目标电脑的真实 IP 或主机名、RDP TCP 端口（默认 3389）、客户端使用的目标名称。使用 DNS 作为真实目标时，询问允许的目标 CIDR。默认让客户端端口和目标端口一致。
5. 网关用户名，以及采用我自选还是由我通过密码管理器生成密码。请在准备阶段完成后提示我在自己的服务器终端输入并确认密码。目标 Windows 的账户密码等到 mstsc 登录时再输。

核对 SSH 目标、监听地址、目标 RDP、证书方式及部署目录。用只包含非秘密设置的配置文件调用 prepare，随后给我一条在交互终端运行 account 的命令。请勿向我要明文密码、私钥内容或 API Token，也勿把这些值写进命令、日志、配置或会话。等我确认密码设置完成后调用 finish，交付网关地址、RDP 文件和验收结果。

优先使用新目录。按我指定的 Git 引用检出，未指定时使用远端默认分支并记录提交。已有部署请先报告状态，按明确的迁移方案处理。保留网关 TLS 认证、通道绑定及目标 NLA。根据我的访问方式核对 DNS 和网络路径；修改现网 DNS、防火墙或公网入口前先确认范围。
```

### OpenWrt / iStoreOS

```text
请在我授权的 OpenWrt/iStoreOS 设备上部署 https://github.com/ituff/RDGWLite。先核对 SSH 主机和指纹、opkg 架构、网关域名与端口、LAN/VPN 或公网访问路径、TLS 方式、目标 Windows 的真实地址与端口、客户端目标名称和网关用户名。

从指定或最近的 GitHub Release 获取版本，按 opkg print-architecture 选 .ipk，核验 SHA256SUMS。已有实例先检查配置、证书及活动会话，备份账号数据和密钥后再升级。重新登录 LuCI 的服务 → RDGWLite，填写网关参数。手动 PEM、HTTP-01 或 Cloudflare DNS-01 按 openwrt/README.md 操作，DNS Token 或网关密码由我在 HTTPS LuCI 输入。若需要动现网 DNS、防火墙或公网入口，先确认范围。

使用 rdgwlite-openwrt target add 登记 Windows 目标，使用 access grant 授权，并运行 health 和 doctor --probe。验收从客户端检查 TLS、网关账号和目标网络路径，导出 .rdp 文件。把真实 Windows 桌面登录与连通性验证分别报告。保持目标的 NLA 和证书验证。
```

## 在服务器上执行

使用本机 Linux Docker Engine、Docker Compose v2、Git 和 Python 3.9 或更新版本。Docker 用户需要有权使用本机 Docker，准备阶段还需 root 或有效的 `sudo` 权限来安装文件和设置 UID 1001 的访问权限。GitHub 私有仓库需要用户先通过自己的 Git 凭据登录。服务器无法访问 GitHub 时，可以从有权限的客户端检出已记录的提交并传到服务器。

```bash
git clone https://github.com/ituff/RDGWLite.git "$HOME/rdgwlite-source"
cd "$HOME/rdgwlite-source"
git rev-parse HEAD
cp scripts/deploy.example.json "$HOME/rdgwlite-deployment.local"
```

将收集到的信息填入 `rdgwlite-deployment.local`。脚本会单独创建实例目录，请把此配置文件放在实例目录之外。示例中的绑定 IP `127.0.0.1` 只供本机连接。接入内网或 VPN 客户端时，填写服务器在相应网段上的 IP，并配置该网段到网关端口的访问权限。

- `certificate.mode` 为 `files` 时填写服务器已有的 `fullchain` 和 `private_key` 绝对路径。私有 CA 可加 `ca` 路径，并将对应根证书加入客户端信任库。现网证书换新时，把新文件发布到实例的 `certs/` 供热加载。文件证书的签发与续期由外部 ACME 客户端管理。
- 使用内置 ACME 时，将 `certificate` 换成 `{"mode":"http-01","email":"admin@example.net","accept_terms":true}`。仅在客户接受 CA 条款后使用 `true`。确认公开 DNS 的 A/AAAA 与 TCP 80 路径可达，脚本使用生产 CA。
- `target.name` 是 `.rdp` 中使用的目标名称。`target.host` 和 `target.port` 指向真实的 RDP 服务。客户端端口不同时加 `target.client_port`。真实目标是 DNS 名称时，在 `target.networks` 中填写允许的 CIDR，例如 `["10.20.30.0/24"]`。目标有证书时，使用与目标证书匹配的名称。
- 需要启用 UDP 时，在部署 JSON 中加入 `"udp_port": 3391` 或自定义端口。脚本会发布该 UDP 端口，客户端通过 HTTPS 网关自动获取。确认客户端到网关及网关到目标的 UDP 路径均可达。

```bash
python3 scripts/deploy.py --instance "$HOME/rdgwlite-instance" --config "$HOME/rdgwlite-deployment.local" --step prepare
```

`prepare` 构建镜像、创建实例、检查证书、登记目标并探测目标 TCP 端口。如果已有经过核验、与当前源码兼容的本机离线镜像，可为每个步骤附上相同的 `--image 镜像名:标签`，跳过构建。

如果服务器拉不到基础镜像或 Go 依赖，在有网络的 Linux 构建机上检出相同提交并运行 `docker build -t rdgwlite:customer-build .`，然后用 `docker save -o rdgwlite.tar rdgwlite:customer-build` 导出。将镜像传到网关服务器，用 `docker load -i rdgwlite.tar` 导入，再为三步命令加上 `--image rdgwlite:customer-build`。构建机输出的镜像架构需要与服务器一致。

下面的 `account` 步骤由用户在交互终端执行。通过 SSH 时使用 `ssh -t` 分配终端。终端会两次提示输入密码，输入时不会回显。密码须为 8–32 个 UTF-16 字符单位，不含控制字符。已有账号会被复用，脚本不会替换它的密码。

```bash
python3 scripts/deploy.py --instance "$HOME/rdgwlite-instance" --config "$HOME/rdgwlite-deployment.local" --step account
```

密码设置完成后，由 Agent 执行授权、验收和导出：

```bash
python3 scripts/deploy.py --instance "$HOME/rdgwlite-instance" --config "$HOME/rdgwlite-deployment.local" --step finish
```

有用户可操作的终端时，可以用 `--step all` 一次完成这三步。失败后可用相同配置重跑相应步骤。更改已有实例前，用 `rdgwlite backup` 导出 SQLite 副本，并保存对应的加密密钥、配置和证书。迁移后用 `doctor --probe` 验证实例。

## 验收

1. 确认 `doctor --probe` 成功。它验证网关证书和 RD Gateway 入口，并从网关拨号到登记的 RDP 地址。
2. 从客户端确认网关域名解析和 HTTPS 端口可达。把导出的 `.rdp` 下载到客户端，网关用户名使用 `.\alice` 这样的格式，随后在 Windows 凭据框使用目标机账号。
3. 让用户确认看到远程桌面。仅完成网关探测时，将 Windows 登录记录为待验证。目标证书有提示时核对名称和信任链，给目标配置受信证书。

## English prompts

### Docker

```text
Deploy RDGWLite on my authorized Linux Docker host using https://github.com/ituff/RDGWLite. First confirm the SSH address, username, authentication method and host fingerprint, the gateway FQDN and external HTTPS port, the bind address and client access path, the RDP target and requested client-side name, the gateway username, and the TLS mode.

Use the requested release or commit and report it. Use an existing PEM chain and key when supplied, or use HTTP-01 after I accept the CA terms and confirm public DNS and TCP 80. Use an external DNS-01 issuer and mount the resulting PEM files if port 80 is unavailable. If the dial endpoint is a DNS name, configure its allowed CIDRs.

Use scripts/deploy.py with a non-secret JSON configuration. Run prepare, give me the command to run account in my interactive terminal, then run finish after I confirm that the gateway password is set. Existing deployments require an assessment and migration plan. Keep secrets out of logs and config. Confirm scope before changing DNS, firewall rules, or public ingress.

Deliver the exact gateway hostname and port, exported .rdp, and separate results for gateway TLS, gateway authentication, target reachability, and Windows desktop login. Keep gateway channel binding and target NLA enabled.
```

### OpenWrt / iStoreOS

```text
Deploy https://github.com/ituff/RDGWLite on my authorized OpenWrt or iStoreOS router. Confirm the SSH host and fingerprint, opkg architecture, gateway name and port, how clients will reach it, TLS mode, the Windows target address, the client-facing target name, and the gateway username.

Select a release package matching opkg print-architecture and verify it with SHA256SUMS. For an upgrade, inspect the installed version, current settings, certificates and active sessions, and back up the state and key. In LuCI under Services → RDGWLite, apply the gateway settings and choose file TLS, HTTP-01, or Cloudflare DNS-01 following openwrt/README.md. I will enter gateway passwords and DNS API tokens in HTTPS LuCI. Confirm any proposed DNS, firewall, or public ingress changes first.

Use rdgwlite-openwrt target add and access grant for the approved Windows target. Run health and doctor --probe, verify the client-side TLS path, and export the .rdp file. Report separately whether gateway authentication, target connectivity, and Windows desktop login were tested. Keep NLA and certificate validation enabled.
```

The Docker helper uses the same `--instance`, `--config`, and optional `--image` arguments for all three steps. See the [English Docker and OpenWrt setup](README.md#english) for direct installation commands.
