# RDGWLite 0.1.0-rc.1 验收记录

验收范围为隔离网络。网关绑定环回地址 `127.0.0.1:24443`，目标为同一个 Compose 网络中的 TCP 回显服务，TLS 信任通过测试 CA 提供。源代码和测试产物均固定到对应版本。

## 构建与依赖

- 新版使用 Go 1.26.11 编译静态 Linux amd64 程序，离线装入最小 Docker 镜像。Go 单元测试验证目标地址规则、数据库备份与旧凭据迁移、会话限额和超时。依赖版本与许可见 [第三方声明](THIRD-PARTY.md)。
- `go vet`、`go mod verify` 和 `govulncheck` 均通过。WebSocket 依赖已固定到包含勘误修复的版本。 [Go 漏洞记录 GO-2026-6278](https://pkg.go.dev/vuln/GO-2026-6278)

## 隔离 Docker 测试

| 检查 | 用例 |
| --- | --- |
| RDGHTTP 双通道 | TLS、NTLMv2、OUT／IN 配对、分段传输、隧道建立、双向转发和关闭 |
| WebSocket | 在同一 TLS 连接上完成 NTLMv2 和 HTTP 升级，再执行双向转发 |
| 认证与授权 | 错误密码、错误或缺失的通道绑定、错误的 NTLM MIC、IN 身份不一致、禁用用户、未登记资源、违规端口、组授权和直接授权 |
| 目标访问 | 拒绝请求期间，目标监听的连接计数保持不变。单元测试拒绝包含禁止地址或地址范围以外 IP 的 DNS 应答 |
| 运维 | 本地 CLI、RDP 配置生成、在线撤销、排空及恢复、按账号终止活动隧道 |
| 证书热切换 | 证书与私钥短暂不匹配时，旧证书继续服务。匹配后验证新握手取得新证书，既有隧道保持数据转发 |
| 数据恢复 | 容器重建后通过认证与转发。使用 SQLite 备份和独立密钥恢复后复测 |

## ACME 隔离试验

使用 Pebble v2.10.3、环回 DNS 和短寿命测试证书验证实际 HTTP-01 签发与自动续期。新 TLS 连接取得了续期证书。模拟 CA 不可用后，续期失败写入告警，当前证书继续服务。服务重启后复用了已验证的续期证书。 [Pebble](https://github.com/letsencrypt/pebble/releases/tag/v2.10.3)

## 客户端兼容性

| 客户端或环境 | 验证状态 |
| --- | --- |
| Windows 11 Enterprise LTSC 24H2，构建 26100 | 原生 SSPI NTLM 隔离自动化验证。提供匹配的 TLS 通道绑定时收到 HTTP 101，省略通道绑定时收到 HTTP 401 |
| Windows 11 24H2、25H2 的 `mstsc.exe` | 待使用真实 Windows 目标验证客户端 UI、导出的 `.rdp`、独立账号及 NLA 登录 |
| macOS、iOS/iPadOS、Android 的 Windows App | 待实机验证 |
| Let's Encrypt HTTP-01 | Compose 配置可解析。待具有公开 DNS 与可达 TCP 80 的环境验证 staging 签发、生产信任链及自动续期 |

设计规格中的生产验收依赖真实 Windows 目标以及可验证的公开网关域名。本次仅启用隔离测试入口。

## 性能基准

在 Ubuntu 24.04.4 LTS amd64、Docker Engine 29.10.1、cgroup v2 上测试。网关容器限额为 1 vCPU 和 256 MiB。测试启动 20 个并发会话，双通道和 WebSocket 各占一半。每个会话每 125 ms 发送并校验 16 KiB，每个方向约 1.05 Mbit/s。隔离环境使用一个临时账号，其并发上限设为 24。

60 分钟负载测试通过。20 个会话完成预定传输，容器重启次数为 0，测试后的活动会话为 0。

| 指标 | 实测 | 设计目标 |
| --- | ---: | ---: |
| cgroup v2 初始内存 | 6.69 MiB | ≤64 MiB |
| cgroup v2 负载内存峰值（每秒抽样） | 15.91 MiB | ≤192 MiB |
| cgroup v2 测试后的空闲内存 | 11.18 MiB | ≤64 MiB |
| 平均 CPU 使用率（单核基准） | 1.52% | 记录实测 |
| 从连接到目标通道就绪的延迟 P95 | 67.08 ms | 记录实测 |
| cgroup v2 `oom_kill` 计数增量 | 0 | 0 |
