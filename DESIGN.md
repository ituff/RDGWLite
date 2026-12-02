# RDGWLite 产品设计规格

版本 v0.1 设计草案

## 1. 产品目标

RDGWLite 是运行在 Linux Docker 上的轻量级远程桌面网关。Windows 用户使用系统自带的远程桌面连接（`mstsc.exe`），通过公网网关域名访问管理员授权的内网 Windows 主机。网关使用独立的本地账号，内网主机继续使用自己的 Windows 账号和网络级别身份验证（NLA）。首版交付单容器部署和运维 CLI。

| 项目 | v0.1 范围 |
| --- | --- |
| 客户端 | Windows 11 24H2、25H2 的 `mstsc.exe` 为验证基线，发布时记录实际系统补丁和客户端版本。macOS、iOS/iPadOS、Android 的 Windows App 单独验证，按通过的版本列入支持矩阵 |
| 目标主机 | 启用 RDP 和 NLA 的 Windows 11 Pro / Enterprise、Windows Server 2022 / 2025。首版每个网关通道对应一个已登记的 RDP 端点 |
| 网关传输 | MS-TSGU 的 RDGHTTP / HTTP 1.1 over TLS，支持 IN/OUT 双通道。WebSocket 升级按候选协议实现和实机覆盖确认，双通道独立验收 |
| 证书 | 内置 ACME HTTP-01 自动签发及续期，默认 Let's Encrypt。也可挂载受信 CA 签发的证书和私钥并热加载 |
| 身份及授权 | 本地网关用户、独立 Windows 用户、按用户或组授权访问指定目标 |
| 部署 | 一台 Linux 主机、一个 Docker 服务、单副本。数据和证书跨容器重建保留 |
| 后续版本 | RPC over HTTP、UDP 侧通道、RDS Broker / RemoteApp、外部身份服务与 MFA、Web 管理、集群部署 |

Microsoft 的网关协议包含 RDGHTTP、RPC over HTTP 和可选 UDP 侧通道，RDGWLite 的支持声明按具体传输和实测客户端版本发布。

## 2. 系统架构

```mermaid
flowchart LR
    C["Windows mstsc.exe"] -->|"HTTPS 443"| G["RDGWLite 网关"]
    G --> A["本地账号与访问策略"]
    G -->|"内网 TCP 3389"| H["已授权的 Windows 主机"]
    G --- L["ACME 签发与续期"]
```

1. 管理员登记目标资源，指定客户端填写的名称、实际目标端点、可用端口以及用户或组授权。
2. 用户在 `mstsc.exe` 设置网关域名，或打开管理员生成的 `.rdp` 文件，输入 RDGWLite 本地账号。
3. 客户端验证网关 TLS 证书并建立 RDGHTTP 连接。网关完成 NTLMv2 校验，再按用户名、账号状态和目标权限决定是否打开通道。
4. 网关从自己的资源表取得内网端点，检查解析结果，只在全部授权检查通过后拨号。Windows 客户端与目标主机在隧道内完成 RDP 协商和 NLA，目标登录凭据由目标主机验证。
5. 网关以固定上限缓冲区转发 RDP 数据，记录认证、授权、连接与关闭事件；协同关闭 IN/OUT、目标连接与计时器。

### 协议与工程实现

| 模块 | 设计 |
| --- | --- |
| RDGHTTP | 按 MS-TSGU 配对 `RDG_OUT_DATA` / `RDG_IN_DATA`，实现握手、隧道与通道创建、数据传输、保活和关闭。会话 ID 用于配对，通道还须绑定已验证身份及相应握手状态 |
| 认证 | 区分 HTTP 连接上的认证上下文与网关隧道授权。验证 `mstsc.exe` 实际使用的 Negotiate / NTLM 路径，维护有时限、一次性的认证挑战，拒绝不受支持的降级 |
| 授权 | 未登记资源或未显式授权时拒绝。统一主机名大小写、末尾点和默认端口，按登记别名精确匹配；只使用管理员配置的拨号地址 |
| 数据面 | Go 流式双向转发、固定缓冲区、拨号和握手超时、背压、空闲回收、每账号及全局并发上限。对半开或异常中断会话释放所有关联资源 |
| 管理面 | 通过容器内 `rdgwlite` CLI 管理用户、组、目标和授权，配置提交前检查，写入本地 SQLite 事务。无公网管理监听端口 |
| 观测 | JSON 审计日志写入标准输出，由 Docker 做日志轮转。健康检查区分进程状态、接入可用性和 ACME 到期或续期告警。会话日志包含事件、UTC 时间、关联 ID、源 IP、账号、资源、结果与时长 |

优先评估复用 `bolkedebruin/rdpgw` 的 Go 协议实现（Apache-2.0）。先固定上游版本，核查依赖及再分发要求，使用真实 Windows 客户端验证协议与 NTLMv2，再决定维护 fork 或按模块复用。上游当前 NTLM 示例采用明文账号配置；该示例只适合隔离环境做短期互通验证，发行版使用下节的凭据存储。

## 3. 本地账号和安全模型

- **两段认证。** 网关账号决定能否连接到资源；目标 Windows 账号决定能否登录及在主机上的权限。在客户端关闭“对远程计算机使用 RD 网关凭据”，保留两套独立凭据。Windows 自带客户端的必验路径是 NTLMv2。企业策略完全阻断目标网关的出站 NTLM 时，本地认证模式不可用。
- **凭据存储。** 通过交互式 CLI 设置或轮换密码，避免密码出现在参数、环境变量和日志中。存储 NTLMv2 所需的等效凭据材料，用 AEAD 加密后写入 SQLite。加密主密钥通过独立、只读的文件挂载；密钥丢失时需重置受影响账户，备份和恢复流程覆盖密钥与数据库。等效凭据按密码等级保护；常用的 Argon2id 密码校验值无法单独完成 NTLMv2 响应验证。网关密码应为专用随机密码，产品不配置默认账号。
- **连接保护。** 网关进程直接终止 TLS，保持认证上下文与连接一致，验证所协商的 MIC 和通道绑定；公网发行前验证受支持的客户端能够在所要求的通道绑定策略下工作。对不满足条件的客户端，仅记录受限网络使用范围。使用账号和来源双维度限速，握手挑战短时有效，日志中省略认证材料和 RDP 内容。
- **目标访问约束。** 逐目标配置允许的网络范围，检查 DNS 解析结果，并连接已校验的地址；限制端口，排除环回、链路本地和部署环境的元数据端点。宿主机或上游防火墙同时约束容器到授权 RDP 网段的流量。TLS 和 ACME 所需的 DNS / HTTPS 出站单独放行。
- **撤销。** 禁用用户或移除权限后立即拒绝新会话，运维管理员可终止该用户的 RDGWLite 现有隧道。终止隧道会断开客户端，Windows 是否注销目标上的会话由目标主机策略决定。

## 4. Docker 与证书

| 事项 | 默认设计 |
| --- | --- |
| 镜像 | Go 多阶段构建，Linux amd64 首发。选用审计通过的最小运行镜像并保留 CA 信任根，使用固定非 root UID、只读根文件系统和最小 Linux capabilities |
| 端口映射 | 宿主 TCP 443 映射到容器 8443。启用 HTTP-01 时，宿主 TCP 80 映射到容器 8080，供 ACME 验证使用。防火墙对外开放所需端口，目标 3389 仅允许指定内网来源 |
| 容器数据 | `/var/lib/rdgwlite` 持久化 SQLite、ACME 账户及证书缓存。独立只读挂载凭据加密密钥。数据库备份通过 SQLite 一致性备份机制执行 |
| 可用性 | Docker 自动重启。季度演练备份恢复；升级使用预检与会话排空，单实例重启可能断开活动会话。证书续期通过同一进程热切换 |
| 网络前提 | 稳定的网关域名和公网入口。若发布 A 和 AAAA 记录，两条路径都纳入连通性验证。默认直接由 RDGWLite 接入 TLS；已存在负载均衡时优先验证四层转发 |

**签发及续期。** 使用成熟 ACME 实现并持久化状态。先在 Let's Encrypt staging 验证，再切生产目录；按 ACME 客户端的续期窗口自动重试，记录证书到期时间和续期状态。校验新证书域名、有效期、证书链及对应私钥后，原子更新新握手使用的证书，已建立连接继续运行。续期失败继续使用仍有效的旧证书，并触发告警。HTTP-01 要求公网 TCP 80；如果环境无法开放该端口，首版可用外部 ACME 客户端通过 DNS-01 签发，再将完整证书链和私钥挂载给网关热加载。内置 DNS-01 可列入后续版本。

## 5. 最小运维功能

| 命令示例 | 预期行为 |
| --- | --- |
| `rdgwlite user add alice` | 交互式输入网关密码，建立本地账号 |
| `rdgwlite user passwd alice` | 轮换账号密码 |
| `rdgwlite user disable alice` | 撤销后续隧道访问 |
| `rdgwlite target add pc01 --name pc01.corp.example --address 10.20.30.11:3389` | 登记目标并校验地址和端口 |
| `rdgwlite access grant --user alice --target pc01` | 保存一条显式授权。组授权使用同一策略模型 |
| `rdgwlite rdp export pc01` | 导出无凭据的 RDP 配置，填入目标名及网关域名，禁用凭据复用并始终使用网关 |
| `rdgwlite session list` / `session terminate` | 查看和中止活动隧道 |
| `rdgwlite doctor` | 检查当前配置、证书状态、持久化存储和目标解析；目标 TCP 探测由运维显式发起 |

命令为设计接口。管理员使用 Docker 宿主权限执行；CLI 能协调在运行服务的策略更新，账号和授权变更提交成功后生效。

## 6. 交付顺序与验收

| 阶段 | 验收条件 |
| --- | --- |
| 1. 协议验证 | 使用受客户端信任的证书，未加入域的 Windows 11 24H2、25H2 客户端通过内网 Windows 目标完成登录。记录 `mstsc.exe` 使用的认证和通道形式；验证客户端 GUI 和 `.rdp` 文件两种配置。测试使用独立网关/目标账号、目标 NLA 启用以及连续重连 |
| 2. 访问控制 | 错误网关密码、禁用账号、未授权目标、违规端口或域名解析地址一律拒绝，并确认网关未向目标拨号。错误的目标 Windows 密码由目标拒绝。认证期的并发限制、超时和资源释放通过测试 |
| 3. 证书与恢复 | 自动签发并通过真实客户端验证信任链。在持续 RDP 会话期间完成证书热切换，另一客户端的新握手取得新证书。模拟暂时续期失败并确认告警、旧证书继续有效。验证容器重建及 SQLite 与密钥恢复 |
| 4. 性能 | 参考环境为 Linux amd64、1 vCPU、256 MiB 容器内存上限，基准覆盖 20 并发、每会话约 1 Mbit/s 的可重复负载，连续 60 分钟，无 OOM、非预期断线或持续增长的会话资源。目标为空闲内存 ≤64 MiB、20 会话内存 ≤192 MiB；记录 cgroup 内存口径、CPU 和握手延迟 P95 |
| 5. 发布 | 打包固定版本镜像、Docker Compose 样例、部署与恢复文档、客户端兼容矩阵、测试结果与依赖许可。声明已通过的 Windows App 平台和版本 |

性能数字是首轮产品目标，尚无实测。发布前根据实际业务负载和基准结果确定推荐规格。若协议验证阶段发现必支持客户端需要当前实现缺少的认证或主传输能力，先补齐对应能力，再进入发布阶段。

## 7. 参考资料

- [Microsoft MS-TSGU 网关协议](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsgu/)
- [Microsoft RDGHTTP 连接与身份验证阶段](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsgu/fa943bcd-51a6-4a81-9322-2b2258bf3e4c)
- [Microsoft MS-NLMP 认证协议](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/)
- [Microsoft RDS 网络端口](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/ports-used-by-rds)
- [Microsoft Windows App 网关设置](https://learn.microsoft.com/en-us/windows-app/network-gateway-proxy-settings)
- [Microsoft NTLM 策略](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-ntlm)
- [Let's Encrypt ACME 验证类型](https://letsencrypt.org/docs/challenge-types/)
- [RDPGW 源代码与许可证](https://github.com/bolkedebruin/rdpgw)
- [RDPGW NTLM 认证说明](https://github.com/bolkedebruin/rdpgw/blob/master/docs/ntlm-authentication.md)
