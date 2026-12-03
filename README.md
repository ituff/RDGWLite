# RDGWLite 0.1.0-rc.1

RDGWLite 是单容器远程桌面网关。网关使用独立的本地账号验证 NTLMv2，再按用户或组授权连接已登记的目标。NLA 和 Windows 登录发生在客户端与目标之间。Linux amd64 发布候选版的验收范围见 [测试记录](TESTING.md)。

网关支持 TLS 上的 RDGHTTP 双通道和 WebSocket，默认验证通道绑定与 NTLM MIC。管理 CLI 仅通过容器内的 SQLite 和 Unix socket 工作。账号、成员及授权变更提交后对新会话生效。凭据数据库存储 AES-GCM 加密的 NT 哈希，密钥单独挂载。

## Docker 部署

希望由 AI Agent 收集配置、通过 SSH 自动部署并导出 `.rdp` 时，使用 [AI 部署指南](DEPLOY_WITH_AI.md)。

准备 Linux amd64、Docker Compose、客户端可解析的网关域名，以及具有受信证书、启用 NLA 的内网 Windows 目标。先复制 `.env.example` 成 `.env` 并填写 `RDGWLITE_GATEWAY`。Compose 默认绑定宿主机回环地址。连接外部客户端时，配置测试网接口及来源防火墙规则。主机或上游防火墙的出站 ACL 只允许容器连接指定的 RDP 网段和端口，以及配置需要的 DNS 与 ACME HTTPS。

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

使用私有 CA 时，把公有信任链文件放入 `certs/ca.pem`，在 `.env` 中设置 `RDGWLITE_CA_FILE=/certs/ca.pem`，并由客户端管理员将相应根证书配置到 Windows 信任库。把新证书和私钥写入挂载目录中的临时文件，再逐个原子重命名为最终文件。网关约每两秒检查一次。两者暂时不匹配时会记录告警，继续使用仍有效且已验证的旧证书。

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

Windows 用户打开导出的 `.rdp`，或在远程桌面客户端中手动设置网关和目标。关闭网关凭据复用。网关提示输入 RDGWLite 账号，目标提示输入独立的 Windows 账号。在企业阻断出站 NTLM 的环境中，需按所在组织策略确认网关认证可用性。公开兼容性声明以实机通过的版本为准。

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

## 备份、迁移和回滚

```bash
docker compose exec gateway rdgwlite backup /var/lib/rdgwlite/backup.sqlite
```

备份通过 SQLite `VACUUM INTO` 生成一致性副本，目标路径需要不存在。分别加密备份数据库与只读密钥。ACME 部署另外备份持久化缓存目录。恢复时停止容器，在新数据目录安装备份文件为 `accounts.sqlite`，由 UID 1001 持有，权限为 `0600`。还原对应的密钥与证书，验证后再启动。替换原数据目录前保存旧目录及其 SQLite 日志文件。用 `doctor` 和独立测试账号做恢复验证。

升级之前先运行 `session drain`，用 `session list` 确认活动会话已退出，再备份并重建容器。取消排空用 `session resume`。首次打开旧 `lab.2` 数据库时，程序在一个事务中将加密密码转换为加密 NT 哈希。迁移前保留旧数据库及密钥的副本。新实例需要重新登记目标和显式授予用户或组权限。回滚到旧版时使用升级前的数据库副本及原始部署配置。

镜像的默认约束为固定 UID 1001、只读根文件系统、移除全部 capabilities、CPU 1 核及内存上限 256 MiB。管理 socket 随服务启动，仅供容器运维使用。数据和证书通过宿主机目录持久化。审计日志写到标准输出，由 Docker 日志驱动轮转。发行镜像的依赖许可见 [第三方声明](THIRD-PARTY.md)。

## 源码与隔离验收

```bash
go test ./...
go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/rdgwlite ./cmd/rdgwlite
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -trimpath -o bin/rdgwlite-test ./cmd/rdgwlite
```

`scripts/lab.py` 在专用 Linux 测试目录运行 Compose、配置私有 CA 与随机临时账号，并在独立 Docker 网络内启动 TCP 回显目标。脚本依赖 Docker、Compose、Python 3、OpenSSL 和本机的无交互 sudo，用于设置测试文件和容器 UID。测试使用预建镜像 `rdgwlite:0.1.0-rc.1`，监听 `127.0.0.1:24443`。测试配置保存在指定目录，另外保存了仅用于复测的随机账号密码。完成后供自动化复测和负载运行。

```bash
python3 scripts/lab.py ~/rdgwlite/rc-lab ./bin/rdgwlite-test
python3 scripts/lab.py ~/rdgwlite/rc-lab ./bin/rdgwlite-test --benchmark 60m
```

额外的 ACME 隔离测试可用 `bash scripts/acme-lab.sh PATH_TO_PEBBLE PATH_TO_PEBBLE_CHALLTESTSRV` 复现。脚本使用本地的 Pebble 测试 CA 和 DNS 服务，检验 HTTP-01、自动续期和缓存重启。Windows 上可运行 `scripts/windows_sspi_smoke.py`，通过受信测试 CA 和 SSH 转发对本机 SSPI 的 NTLM 通道绑定作正反验证。脚本从标准输入读取隔离环境的测试密码。 [Pebble](https://github.com/letsencrypt/pebble)

离线发布可预先编译静态 Linux amd64 二进制，再将其与 `THIRD-PARTY.md`、`licenses/`、部署主机受维护的系统公有 CA bundle `ca-certificates.crt` 放入独立构建目录。使用 `docker build -f docker/offline.Dockerfile -t rdgwlite:0.1.0-rc.1 PATH_TO_CONTEXT`。

产品范围、架构和验收条件见 [设计规格](DESIGN.md)。
