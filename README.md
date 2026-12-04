# OpenVPN 企业内网统一管理控制台

面向 Windows Server 的 OpenVPN 2.6 / 2.7 服务端桌面管理控制台（`v1.0.0`），提供 ECDSA P-256 证书生命周期管理、服务端网络与路由策略事务化部署、员工与无人值守节点账号管理、客户端配置分发及实时在线会话监控。

## 交付产物

| 文件 | 说明 |
| :--- | :--- |
| `dist\vpn-gui.exe` | 单文件高分屏（Per-Monitor DPI v2）桌面控制台，内嵌原生 `auth.exe` 并在编译期绑定 SHA-256 指纹 |
| `dist\auth.exe` | Go 静态编译（`CGO_ENABLED=0`）的独立 `via-file` 登录校验器，零外部运行时依赖 |

部署服务端配置时，`vpn-gui.exe` 先校验内嵌 `auth.exe` 的 SHA-256 指纹，再将其原子释放至 `data\auth.exe` 供 `OpenVPNService` 直接调用，运行期不依赖临时解压目录。

## 架构分层与数据契约

代码遵循严格单向分层依赖（`ui -> app -> infra -> domain`），后端三层不包含任何 GUI 依赖：

```text
cmd/auth/                  # Go 原生 via-file 认证器（读取同目录无 BOM 六列 users.csv，恒定时间校验）
src/ovpn_manager/
├─ cli.py                  # CLI 入口、Per-Monitor DPI v2 初始化与 --version / --verify-bundle 自检
├─ domain/                 # 纯领域模型、网络/路由/账号参数校验、PBKDF2 哈希与双向无损配置编解码
├─ infra/                  # 原子文件操作、重解析点拦截、Well-Known SID ACL、Win32 SCM/端口探测、PKI 与仓储
├─ app/                    # AppServices 事务编排与 HealthSnapshot 漂移检测门面
└─ ui/                     # 高分屏自适应三页签工作台、可折叠高级策略区与主线程异步任务调度
```

### 目录结构与单一事实源

程序默认使用同级目录下的 `data\` 存储自有状态（可通过 `--data-dir` 指定）：

```text
data\
├─ auth.exe                # 部署时从控制台内嵌资源释放并复核 SHA-256 的原生认证器
├─ users.csv               # 无 BOM UTF-8 六列账号表（唯一账号与节点路由事实源）
├─ management.pw           # 本地管理接口随机认证口令
├─ tmp\                    # OpenVPN via-file 专用隔离临时目录
├─ pki\                    # 唯一证书源：ca.key, ca.crt, server.key, server.crt, ta.key
├─ backup\                 # 证书续签、覆盖初始化与配置变更前的自动备份
└─ settings.json           # 本地偏好（openvpn_dir, public_host, profile_name）
```

- **服务端网络与会话参数**：以已部署的 `config-auto\server.ovpn` 为唯一事实源，支持全部 14 项网络配置与节点回程路由的双向无损解析；界面存在未应用草稿更改时自动阻止导出客户端配置。
- **最小权限 ACL 与符号链接防护**：所有目录与文件权限通过 `icacls` 与语言无关的 Well-Known SID（`*S-1-5-32-544` Administrators、`*S-1-5-18` SYSTEM、`NT SERVICE\OpenVPNService`）精确收紧，全程拒绝 NTFS 符号链接或目录联接点（Reparse Point）。`data\pki\` 与 `data\backup\` 仅向管理员和 SYSTEM 开放，服务账户不接触 `ca.key`。

### 无 BOM 六列 `users.csv` 契约

`data\users.csv` 强制采用无 BOM 的 UTF-8 编码，表头固定为以下六列（任一列缺失、含 BOM 或行数据格式异常时，Python 仓储与 Go `auth.exe` 均整表拒绝）：

```csv
username,password_hash,enabled,fixed_ip,expires_at,iroutes
```

| 列名 | 格式与校验约束 |
| :--- | :--- |
| `username` | `1–64` 位小写字母、数字及 `._-`，须以小写字母或数字开头且不以 `.` 结尾；禁止 OpenVPN 保留词与 Windows 设备名 |
| `password_hash` | `pbkdf2_sha256$<iterations>$<salt_hex>$<digest_hex>`（默认 `600000` 次迭代 + 16 字节随机盐） |
| `enabled` | `1`（启用）或 `0`（禁用） |
| `fixed_ip` | 当前 VPN 网段静态保留池内的 IPv4 地址；留空表示从动态地址池自动分配 |
| `expires_at` | 本地日历日 `YYYY-MM-DD`，到期日当天全天有效，次日零点起自动失效；留空表示长期有效 |
| `iroutes` | 节点下挂的 RFC 1918 内网子网（`/8 ~ /30` 严格主机位归零 CIDR），多条网段以 `;` 分隔（如 `192.168.20.0/24;10.50.0.0/16`，单账号最多 16 条） |

- **抗侧信道恒定时间认证**：无论账号不存在、已禁用、已过期或表格异常，`auth.exe` 均完整执行一次 PBKDF2-HMAC-SHA256 与 `subtle.ConstantTimeCompare`，消除计时侧信道。
- **CCD 派生对账**：`config-auto\ccd\<username>` 由系统按 `users.csv` 全量生成并自动清理孤儿文件——凡配置了 `fixed_ip` 或 `iroutes` 的账号均自动写入对应的 `ifconfig-push` 与 `iroute` 指令。新增或修改节点 `iroutes` 后，控制台自动检测并提示重新应用服务端配置以同步内核回程路由。

### 虚拟网段与静态 / 动态地址池切分（`/16 ~ /24`）

服务端支持主机位归零的 RFC 1918 `/16 ~ /24` 私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`，默认 `10.8.0.0/24`）。第 `1` 个主机地址固定为服务端网关，其余可用地址按公式自动切分为**静态保留池**（`ifconfig-push`）与**动态分配池**（`server ... nopool` + `ifconfig-pool`）：

- 静态保留池起止偏移：`[2, static_end]`，其中 `/24` 下 `static_end = 99`，`/16 ~ /23` 下 `static_end = min(max(99, num_addresses // 4 - 1), 4095)`
- 动态分配池起止偏移：`[static_end + 1, num_addresses - 2]`

典型掩码切分示例（以 `10.8.0.0` 为基准）：

| 虚拟网段 | 服务端网关 | 静态保留池（固定虚拟 IP） | 动态分配池（自动分配） | 总可用客户端地址 |
| :--- | :--- | :--- | :--- | :--- |
| `10.8.0.0/24` | `10.8.0.1` | `10.8.0.2 – 10.8.0.99` | `10.8.0.100 – 10.8.0.254` | 253 |
| `10.8.0.0/23` | `10.8.0.1` | `10.8.0.2 – 10.8.0.127` | `10.8.0.128 – 10.8.1.254` | 509 |
| `10.8.0.0/22` | `10.8.0.1` | `10.8.0.2 – 10.8.0.255` | `10.8.1.0 – 10.8.3.254` | 1,021 |
| `10.8.0.0/16` | `10.8.0.1` | `10.8.0.2 – 10.8.15.255` | `10.8.16.0 – 10.8.255.254` | 65,533 |

调整虚拟网段时，若既有固定 IP 超出目标网段静态保留池，控制台提供按网段内相对主机偏移自动平移或清空冲突固定 IP 两种迁移策略。

## 网络路由、安全基线与客户端防冲突机制

### 密码学与 `ovpn-dco` 安全基线

- **PKI 与密钥交换**：全链路采用 ECDSA P-256 证书与现代椭圆曲线密钥交换（`tls-groups X25519:secp256r1`，`dh none`）。CA 根证书有效期 3650 天（`CA:TRUE, pathlen:0`），服务端证书有效期 825 天（含 `SAN=DNS:server` 与 `serverAuth` 扩展）。续签服务端证书时自动轮换私钥并保持 CA 不变，已分发的客户端配置无需重新导入。
- **传输加密与内核卸载**：强制 `tls-version-min 1.3` 与 `tls-crypt`（`ta.key`）保护控制通道；数据通道限定为 `AES-256-GCM:AES-128-GCM`，默认保持 Windows `ovpn-dco` 内核态数据通道加速。
- **管理接口防护**：本地管理接口固定绑定 `127.0.0.1:7505`，强制校验 `management.pw` 随机口令并核验监听进程可执行文件身份。

### 路由分发、DNS 与高级会话策略

- **基础路由与全局网关**：
  - **推送内网路由**：支持配置最多 32 条 `/8 ~ /32` 单播 IPv4 网段（下发 `push "route <net> <mask>"`），自动拦截 `0.0.0.0/0`、回环地址及与 VPN 网段或节点 `iroutes` 的重叠网段。
  - **节点子网路由（Site-to-Site `iroute`）**：对绑定 `iroutes` 的分支网关节点，系统在写入 `ccd\<username>` 内 `iroute` 的同时，于 `server.ovpn` 同步生成顶层 `route` 与 `push "route ..."`，打通中心与各分支子网回程转发。
  - **全局流量接管与 DNS 防泄露**：勾选 `redirect-gateway` 下发 `push "redirect-gateway def1"`；支持推送最多 4 个单播 IPv4 DNS 与 RFC 1123 内网搜索域（`dhcp-option DOMAIN`），同时开启全局流量与推送 DNS 时自动附加 `push "block-outside-dns"`。
- **高级网络与会话策略**：
  - **绑定监听 IP**：留空监听全部网卡，或指定本机单播 IPv4 / IPv6 地址（绑定 IPv6 时自动使用 `udp6` / `tcp6-server`）。
  - **UDP 分片钳制（`mssfix`）**：UDP 模式默认 `mssfix 1400`（可调范围 `1200–1472`，填 `0` 关闭），适应跨公网/云专线 MTU；切换 TCP 模式时自动置零忽略。
  - **连接容量与免重登令牌**：支持配置 `max-clients`（默认 `150`，上限随网段容量至 `4096`）、`auth-gen-token <3600..604800> external-auth`（默认 `24` 小时 / `86400` 秒，确保启用 `auth-nocache` 的客户端在密钥重协商时不断连）及运行日志级别 `verb 1..4`（默认 `3`）。
  - **互通与多端策略**：默认关闭 `client-to-client` 保持终端隔离与 `ovpn-dco` 加速，勾选开启时自动配对 `disable-dco` 交由用户态转发；按需支持 `duplicate-cn`（绑定固定 IP 或 `iroute` 的节点账号请勿多设备复用）。

### 自定义配置名称与节点专属命名防冲突

- **员工终端配置**：在“账号与客户端分发”页可自定义客户端配置名称（默认 `corp-vpn`，支持中英文、数字及 `._-`，禁止命名为 `server` 或系统保留设备名），导出文件默认预填 `<配置名称>.ovpn`，便于终端在同一客户端软件中区分多套企业网络。
- **无人值守节点接入包**：选中账号并核验当前密码后导出受管理员权限保护的 `<username>-vpn-node.zip`，压缩包内生成专属命名的 `<username>.ovpn`（内含 `auth-user-pass <username>.pass`）、`<username>.pass` 与 Windows/Linux 双平台 `部署说明.txt`，避免多节点配置文件放入同一 `config-auto` 或 `/etc/openvpn/client/` 目录时发生覆盖冲突。

## Windows Server 部署与系统转发配置

### 上线流程

1. 安装官方 OpenVPN 2.6 或 2.7 MSI 安装包，确保勾选 **OpenVPN Service** 与 **OpenSSL Utilities**。
2. 将 `dist\vpn-gui.exe` 放置于机器级目录（如 `C:\OpenVPN-Manager\vpn-gui.exe`，切勿置于桌面或下载等用户个人目录），右键选择**以管理员身份运行**。
3. 在“服务部署与证书”页依次点击 **初始化 PKI 证书与密钥** 与 **应用配置并重启服务**（系统按“先停服 → 收紧 ACL → 同步账号/认证器/PKI/CCD → 写入 `server.ovpn` → 启动服务并核验日志与端口监听”顺序完成事务部署），随后前往“账号与客户端分发”页保存连接地址、创建账号并导出配置文件。

### 防火墙、IPv4 内核转发与 `NetNat` 配套命令

本程序不直接修改操作系统防火墙规则、内核路由表或网卡设置。部署完成后，可在“服务部署与证书”页点击 **复制防火墙与转发命令**，或参考以下命令在管理员终端执行：

1. **放行 OpenVPN 服务端监听端口**（以默认 `UDP 1194` 为例，云服务器需同步放行安全组入方向）：

```powershell
netsh advfirewall firewall add rule name="OpenVPN-Service-UDP-1194" dir=in action=allow protocol=UDP localport=1194
```

2. **开启 Windows Server IPv4 内核转发与 `NetNat`**（启用推送内网路由、全局流量接管或节点子网 `iroute` 时必需；控制台会自动检测注册表 `IPEnableRouter` 状态并在未开启时给出提示）：

```powershell
# 开启当前网卡与持久化注册表 IPv4 转发
Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1

# 按需创建源地址转换 NAT（当内网目标主机未配置指向 VPN 服务器的回程静态路由，或开启了全局流量接管时执行）
New-NetNat -Name "OpenVPN-NAT" -InternalIPInterfaceAddressPrefix "10.8.0.0/24"
```

3. **内网业务主机按最小权限放行具体端口**（仅针对实际业务协议与端口放行 VPN 源网段或指定节点固定虚拟 IP）：

```powershell
netsh advfirewall firewall add rule name="OpenVPN-Internal-HTTPS" dir=in action=allow protocol=TCP localport=443 remoteip=10.8.0.0/24
```

## 构建与测试

### 开发环境准备

- Windows 10 / 11 或 Windows Server 2019 / 2022（x64）
- Go 1.23+
- Python 3.12+（使用 `uv` 创建 `.venv` 并安装 `pytest`、`pyinstaller` 开发依赖）

```powershell
uv venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
```

### 一键可复现构建

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

构建脚本按序执行以下五步流水线，任一步骤失败立即中止：

1. 在 `cmd\auth` 执行 `go test ./...`、`go vet ./...`，并以 `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags "-s -w"` 编译静态二进制 `build\auth.exe`；
2. 计算 `build\auth.exe` 的 SHA-256 指纹并写入 `src\ovpn_manager\_build_meta.py`；
3. 运行 `.venv\Scripts\pytest.exe -q` 全量四层自动化测试套件（禁用字节码缓存写入并自动清理缓存目录）；
4. 调用 `pyinstaller --noconfirm --clean vpn-gui.spec` 打包单文件 `dist\vpn-gui.exe`（嵌入 Per-Monitor DPI v2 Manifest 与 Windows PE `VERSIONINFO` `1.0.0` 版本资源）并同步 `dist\auth.exe`；
5. 将 `dist\vpn-gui.exe` 单独复制到全新的空 `%TEMP%` 隔离目录依次执行 `--version`、PE `VersionInfo` 版本资源核验与 `--verify-bundle`，确认版本号为 `1.0.0`、退出码为 `0` 且输出 `BUNDLE OK`，随后清理 `build\` 等中间目录。

### 常用验证与启动参数

```powershell
# 运行 Go 认证器单元测试
Push-Location cmd\auth; go test -v -cover ./...; Pop-Location

# 运行全量 Python 四层测试（领域层 / 基础设施层 / 服务与 UI 交互 / 跨语言与真机 OpenVPN 工具链）
$env:PYTHONDONTWRITEBYTECODE = "1"
.\.venv\Scripts\pytest.exe -v -p no:cacheprovider

# 查看程序版本号并校验单文件控制台内嵌 auth.exe 完整性
.\dist\vpn-gui.exe --version
.\dist\vpn-gui.exe --verify-bundle

# 指定自定义数据目录或 OpenVPN 安装目录启动
.\dist\vpn-gui.exe --data-dir "D:\OpenVPN-Data" --openvpn-dir "C:\Program Files\OpenVPN"
```
