# Docker 部署

适用于 Linux x86_64 和 ARM64 主机，需安装 Docker Compose v2。首次部署向导适合全新实例；已有实例或希望自己准备证书和账号时，可使用手动 Compose 配置。

## 首次部署向导

先获取本仓库的 Compose 配置和示例环境文件：

```sh
git clone https://github.com/ituff/RDGWLite.git
cd RDGWLite
cp .env.example .env
```

在 `.env` 中设置 `RDGWLITE_IMAGE=ghcr.io/ituff/rdgwlite:v0.1.0-rc.5`。默认情况下 HTTPS、首次设置和管理端口仅绑定宿主机回环地址。若准备从 LAN 或 VPN 打开向导，在启动前将 `RDGWLITE_BIND_IP` 改为相应接口地址；管理端口仍建议只绑定回环地址并通过 SSH 转发访问。

启动预构建镜像：

```sh
docker compose -f compose.setup.yaml up -d --no-build --pull always
docker compose -f compose.setup.yaml logs gateway
```

查看日志中的 `setup_code` 和 `certificate_sha256`，打开 `https://127.0.0.1:9443/`，核对浏览器显示的本地管理证书指纹，再输入一次性设置码。远程主机可先建立 SSH 转发：

```sh
ssh -N -L 9443:127.0.0.1:9443 USER@DOCKER_HOST
```

向导会收集网关域名和端口、TLS 方式、访问限制、首个管理员，以及可选的 RDP 目标和授权。密码与 DNS API Token 应直接在 HTTPS 页面输入。完成后设置码失效，管理地址转为管理员登录页面。后续重启和升级继续使用 `compose.setup.yaml`，以保留向导创建的数据卷。

HTTP-01 需要公网 TCP 80 到达 `.env` 中的 `RDGWLITE_SETUP_HTTP_PORT`。使用 PEM 或 DNS-01 时，可在启动前将其改为未占用的主机端口。

## 启用 Web 管理界面

首次设置完成后，Web 管理端口默认已经由 `compose.setup.yaml` 发布。使用 HTTPS 和网关域名登录；管理账号需是已授予管理员权限的网关用户。通过 LAN/VPN 远程管理时，调整 `RDGWLITE_ADMIN_BIND_IP`，并仅允许受信任管理网络访问该端口。

如果不使用首次设置向导，可在常规服务上叠加管理界面：

```sh
docker compose -f compose.yaml -f compose.admin.yaml up -d --build
docker compose exec gateway rdgwlite user add admin
docker compose exec gateway rdgwlite user admin admin
```

这里的 `user admin admin` 为名为 `admin` 的现有网关用户授予管理员角色。查看 [Web 管理界面 Wiki](wiki/web-console.md) 了解管理功能。

## 手动 Compose 部署

此方式由管理员准备状态目录、凭据密钥、证书和网关用户。新建实例目录并设置 `.env` 中的网关域名：

```sh
cp .env.example .env
sudo install -d -m 0700 -o 1001 -g 1001 state
sudo install -d -m 0755 secrets certs
sudo sh -c 'umask 077; set -C; openssl rand 32 > secrets/credential.key'
sudo chown 1001:1001 secrets/credential.key
sudo install -o 1001 -g 1001 -m 0644 /path/to/fullchain.pem certs/fullchain.pem
sudo install -o 1001 -g 1001 -m 0600 /path/to/privkey.pem certs/privkey.pem
docker compose config --quiet
docker compose up -d --build
docker compose exec gateway rdgwlite health
```

容器以固定非 root 用户运行。宿主机状态目录、密钥和证书应保持上述访问权限。设置网关账号、目标和授权：

```sh
docker compose exec gateway rdgwlite user add alice
docker compose exec gateway rdgwlite target add pc01 --name pc01.example.net --address 192.0.2.11:3389
docker compose exec gateway rdgwlite access grant --user alice --target pc01
docker compose exec -T gateway rdgwlite rdp export pc01 > pc01.rdp
```

若从 GHCR 使用发布镜像，确保 `.env` 中设置 `RDGWLITE_IMAGE=ghcr.io/ituff/rdgwlite:v0.1.0-rc.5`，然后改用：

```sh
docker compose up -d --no-build --pull always
```

离线安装时，从 [GitHub Releases](https://github.com/ituff/RDGWLite/releases) 下载匹配架构的 Docker 归档及 `SHA256SUMS`，校验并执行 `docker load -i rdgwlite-v0.1.0-rc.5-linux-amd64.tar.gz`。将 `RDGWLITE_IMAGE` 指向该归档中的标签，再使用 `--no-build --pull never` 启动。

## 网络和可选功能

- 默认只将客户端 HTTPS 端口暴露在指定宿主机地址。仅当已配置 HTTP-01 或 UDP 时，才发布相应端口。
- 网关到目标的 RDP 端口须可达；客户端不需要直接访问目标。
- UDP 侧通道默认关闭。按需使用 `compose.udp.yaml`，并同时放通客户端到网关及网关到目标的 UDP 流量。
- HTTP-01 使用 `compose.acme.yaml`。生产签发前配置 DNS、TCP 80 路径并接受 CA 条款。
- 更新证书或设置时避免把私钥、密码和 DNS Token 放入命令历史、镜像或日志。

服务健康状态可通过以下命令查看：

```sh
docker compose exec gateway rdgwlite health
docker compose exec gateway rdgwlite doctor
```
