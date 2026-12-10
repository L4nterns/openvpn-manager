# 安全接入管理平台与客户端

面向 Windows（`amd64`）、Linux（`amd64`）与 macOS Apple Silicon（`darwin/arm64`，macOS 12+）的纯 Go（`CGO_ENABLED=0`）OpenVPN 安全接入套件（`v1.0.0`）。服务端与客户端均内置离线 OpenVPN 2.7.10 核心引擎，服务器与终端节点均无需预装 OpenVPN 或联网拉取系统依赖。`dist/` 目录仅交付三端 `enterprise-vpn-server` 单文件程序，绑定网关证书的单文件客户端由服务端初始化 PKI 后现场注入配置导出；iOS、Android、Intel Mac 等其他平台通过服务端导出的标准 `.ovpn` 配置文件接入。

服务端与导出客户端各自支持桌面图形界面（GUI）、命令行（CLI）与系统后台服务（Service）三种运行形态。

## 三端交付产物

`dist/` 目录仅交付以下 3 个服务端单文件程序；Windows、Linux 与 macOS（Apple Silicon）客户端空白模板在构建期间编译并嵌入服务端内部，不单独输出未绑定证书的客户端二进制。

| 交付产物路径 | 目标平台 | 内嵌内容 | 支持运行形态 |
| :--- | :--- | :--- | :--- |
| `dist/windows-amd64/enterprise-vpn-server.exe` | Windows x64 | WHQL 签名 OpenVPN 2.7.10 + `ovpn-dco` 2.8.15.0（Build ≥ 19041）/ `tap-windows6` 9.27.0.0（Server 2016/2019 自动兼容）驱动 + 三端客户端模板 + `auth-verify` 认证入口 | WebView2 GUI / Headless Web / CLI / Windows Service |
| `dist/linux-amd64/enterprise-vpn-server` | Linux x64 | 静态 `musl` OpenVPN 2.7.10（含 `DCO` 与 `sitnl` Netlink 引擎）+ 三端客户端模板 + `auth-verify` 认证入口 | 桌面浏览器 GUI / Headless Web / CLI / systemd |
| `dist/darwin-arm64/enterprise-vpn-server` | macOS Apple Silicon（M1–M4，macOS 12+） | 静态 OpenVPN 2.7.10（原生 `utun` 隧道）+ 三端客户端模板 + `auth-verify` 认证入口 + Mach-O 代码签名 | 桌面浏览器 GUI / Headless Web / CLI / launchd |

服务端完成 PKI 初始化与网络配置后，可通过管理台「客户端分发」或 CLI `enterprise-vpn-server export` 导出以下四类产物：

| 导出产物文件名 | 目标平台 | 封装机制与内嵌引擎 |
| :--- | :--- | :--- |
| `enterprise-vpn-client-<标识名>-windows-amd64.exe` | Windows x64 | PE 尾部载荷，内置 OpenVPN 2.7.10 与 WHQL 签名 `ovpn-dco` / `tap-windows6` 驱动（按系统版本自动适配，`tapctl` 准备虚拟网卡），支持桌面窗口、命令行与 Windows 服务 |
| `enterprise-vpn-client-<标识名>-linux-amd64` | Linux x64 | ELF 尾部载荷，内置静态 OpenVPN 2.7.10（含 `DCO` 与 `sitnl` 路由引擎，无外部运行时依赖），支持桌面窗口、`connect` 终端接入与 `systemd` 服务 |
| `enterprise-vpn-client-<标识名>-darwin-arm64` | macOS Apple Silicon（macOS 12+） | Mach-O `__LINKEDIT` 内联载荷并由纯 Go 重算 4 KiB 页 SHA-256 `LC_CODE_SIGNATURE`（`CS_ADHOC`），内置静态 OpenVPN 2.7.10（原生 `utun` 隧道），支持原生管理员授权、`scutil` 动态 DNS 注入与 `launchd` 服务 |
| `<标识名>.ovpn` | 其他平台（iOS / Android / Intel Mac 等） | 内联 `<ca>` 与 `<tls-crypt>` 证书块的标准通用配置文件 |

通过 Go 平台构建标签（`windows && amd64`、`linux && amd64`、`darwin && arm64`）隔离各平台运行时资源；`enterprise-vpn-client` 仅内嵌目标平台自身引擎，不携带跨平台冗余二进制。

## 工程目录与架构分层

代码遵循单向分层依赖（`cmd -> ui -> app -> infra -> domain`），`internal/domain` 仅依赖 Go 标准库与 `internal/version` 常量，不包含操作系统副作用。

```text
cmd/
├─ enterprise-vpn-server/          # 服务端入口：GUI/Web、CLI、Service 控制、彻底卸载与 auth-verify 快速通道
└─ enterprise-vpn-client/          # 客户端入口：桌面窗口与托盘、前台 CLI 连接、后台系统服务与环境卸载
internal/
├─ version/              # 版本号（1.0.0）、产品名称、三端服务名与默认网络常量
├─ domain/               # 账号 CSV 契约、PBKDF2 恒定时间认证、地址池切分、server.ovpn 双向编解码、PE/ELF/Mach-O 载荷与纯 Go ad-hoc 签名
├─ authverify/           # OpenVPN via-file 登录凭据校验核心（O_NOFOLLOW + os.SameFile 防绕过与恒定时间校验）
├─ infra/                # 原子写盘、ACL 权限收紧、纯 Go ECDSA P-256 PKI、管理端口、SCM/systemd/launchd 与运行时生命周期
├─ app/                  # 服务端事务编排、失败自动回滚、运行态健康巡检、彻底卸载与三端及标准 .ovpn 导出
├─ serverui/             # 服务端五模块管理台（运行总览、网络与服务、账号管理、客户端分发、会话与日志，含备份恢复与清空前导出门禁）及一次性令牌 API
├─ clientengine/         # 客户端配置加载、运行时释放校验、内存通道与内核隧道锁状态机、推送路由/DNS 与 scutil 注入、凭据存储、开机自启与环境卸载
├─ clientui/             # 客户端 WebView2/桌面界面、推送路由/DNS 展示、设置抽屉（网卡驱动/虚拟网卡/本机记录与一键卸载）及 Windows 原生系统托盘
├─ bundled/              # Windows、Linux 与 macOS 离线 OpenVPN 运行时压缩包、平台条件编译封装与安全释放校验
└─ buildtool/            # packruntime（三端运行时采集校验打包与 Mach-O 签名校验）与 genres（纯 Go 盾牌图标及 PE 版本资源生成）
```

## 运行模式与常用命令

### 服务端 `enterprise-vpn-server`

程序可在任意目录（包括下载目录、桌面等）直接双击或无参运行，默认进入图形管理平台，业务数据自动存放于机器级固定目录：

- **Windows**：`C:\ProgramData\EnterpriseVPN\server`（`%ProgramData%\EnterpriseVPN\server`）
- **Linux**：`/var/lib/enterprise-vpn/server`
- **macOS**：`/Library/Application Support/EnterpriseVPN/server`

以上路径均支持通过 `--data-dir` 覆盖。Windows 桌面版保持 PE 清单为 `asInvoker`（且为 GUI 子系统，双击启动桌面窗口无黑框闪现），普通终端可直接执行 `--version`、`--help`、`verify-bundle`、离线子命令（附加 `--offline`）与 `auth-verify`，不受 Win32 Error 740 阻断；在 Windows PowerShell 交互终端下如需同步等待命令输出或交互运行（例如 `--help`、`web`、`service install`），可附加 `| Out-Host` 或使用 `Start-Process -Wait -NoNewWindow`（脚本捕获/重定向与 Linux / macOS 终端默认同步）。Windows 下桌面 GUI 模式（无参双击或 `gui` 子命令）启动时先检查是否已有实例运行：已有实例则唤醒窗口并退出，不重复触发 UAC；未运行且非管理员时在建窗前自动发起 UAC 提权重启，取消授权则直接退出。全平台控制台统一采用纯内存会话令牌（零 Cookie、零 `localStorage`、零 `sessionStorage`，一次性引导令牌 10 分钟内有效）：Windows WebView2 由宿主在每次加载/刷新时通过内存脚本自动注入（支持 F5 刷新），未安装 WebView2 Runtime 时不以管理员令牌启动回退浏览器，而是自动复制一次性认证链接至剪贴板并通过原生窗口持续托管（点「是」重新签发并复制新链接，点「否」安全关闭控制台且不影响后台 VPN 服务）；Linux / macOS 桌面 GUI 仅拉起禁用扩展且带临时独立 `0700` Profile 的隔离 Chromium，不可用时回退至终端打印一次性链接而不唤起日常默认浏览器；无桌面服务器可使用 `web` 子命令启动无头 Web 控制台（仅监听本机回环地址，管理与配置操作需在管理员或 `sudo` 终端运行，远程访问建议配合 `ssh -L` 端口转发），普通浏览器标签页刷新（F5）会主动释放内存令牌，重新启动 `web` 控制台进程即可获取新链接且不会中断后台运行中的 VPN 系统服务。

```powershell
# 启动图形管理平台（默认使用机器级数据目录，可附加 --data-dir 与 --openvpn-dir 覆盖）
enterprise-vpn-server
enterprise-vpn-server gui --data-dir "C:\ProgramData\EnterpriseVPN\server"

# 启动无头 Web 控制台（限定本机回环地址并打印一次性认证链接）
enterprise-vpn-server web --listen 127.0.0.1:9443

# 查询运行状态（支持 --json 输出结构化健康快照）
enterprise-vpn-server status --json

# 初始化或续签纯 Go ECDSA P-256 PKI 与 2048-bit ta.key
enterprise-vpn-server pki init
enterprise-vpn-server pki renew

# 账号管理、分发设置、配置部署、在线会话、日志与防火墙命令（登录密码至少 12 位字符）
enterprise-vpn-server account add --user alice --pass "StrongPass!2026" --fixed-ip 10.8.0.10 --iroutes "192.168.50.0/24"
enterprise-vpn-server account edit alice --fixed-ip 10.8.0.12 --iroutes "192.168.60.0/24" --enable
enterprise-vpn-server account list
enterprise-vpn-server account disable --user alice
enterprise-vpn-server settings set --public-host vpn.example.com --profile-name corp-vpn
enterprise-vpn-server settings show --json
enterprise-vpn-server apply --port 1194 --proto udp --vpn-network 10.8.0.0/24 --push-routes "192.168.20.0/24" --client-to-client
enterprise-vpn-server sessions list --json
enterprise-vpn-server sessions kick --user alice
enterprise-vpn-server logs --lines 100
enterprise-vpn-server firewall --os windows   # 可选 windows | linux | darwin

# 导出三端绑定证书的单文件客户端（--host 可选，留空由终端首次连接时填写）或其他平台通用 .ovpn（须指定 --host）
enterprise-vpn-server export --platform windows-amd64 --profile corp-vpn -o enterprise-vpn-client-corp-vpn-windows-amd64.exe
enterprise-vpn-server export --platform linux-amd64   --host vpn.example.com --profile corp-vpn -o enterprise-vpn-client-corp-vpn-linux-amd64
enterprise-vpn-server export --platform darwin-arm64  --host vpn.example.com --profile corp-vpn -o enterprise-vpn-client-corp-vpn-darwin-arm64
enterprise-vpn-server export --platform ovpn          --host vpn.example.com --profile corp-vpn -o corp-vpn.ovpn

# 数据备份导出与恢复（.zip 包含 CA/服务端证书、账号表与配置）
enterprise-vpn-server backup export -o enterprise-vpn-backup.zip
enterprise-vpn-server backup import enterprise-vpn-backup.zip

# 后台服务安装、启停、开机自启开关与彻底卸载
enterprise-vpn-server service install
enterprise-vpn-server service restart
enterprise-vpn-server service status
enterprise-vpn-server service autostart status
enterprise-vpn-server service autostart on
enterprise-vpn-server service autostart off
enterprise-vpn-server uninstall --yes

# 完整性自检与版本查询
enterprise-vpn-server verify-bundle
enterprise-vpn-server verify-client enterprise-vpn-client-corp-vpn-darwin-arm64
enterprise-vpn-server version
```

#### 服务端 GUI 与 CLI 能力对照

| 管理台模块与操作 | 对应 CLI 命令与核心参数 |
| :--- | :--- |
| 运行总览（证书有效期、服务状态、监听端口、在线会话） | `enterprise-vpn-server status [--json] [--data-dir D]` |
| 顶栏状态链（证书 → 服务 → 监听 → 通道）与启停按钮 | `enterprise-vpn-server service start\|stop\|restart\|status` |
| 开通向导第 1 步「部署并启动服务」 | `enterprise-vpn-server apply`（一步自动完成引擎部署、PKI 初始化、配置生成并启动服务；亦可分步执行 `service install` / `pki init` / `apply` / `service start`） |
| 开通向导第 2 步「创建账号并导出客户端」 | `enterprise-vpn-server account add ...`、`enterprise-vpn-server export ...`、`enterprise-vpn-server firewall ...` |
| 网络与服务 · 证书与密钥 (PKI) 初始化与续签 | `enterprise-vpn-server pki init`、`enterprise-vpn-server pki renew` |
| 网络与服务 · 应用 14 项网络配置与迁移策略 | `enterprise-vpn-server apply [--port P] [--proto udp\|tcp] [--vpn-network CIDR] [--bind-ip IP] [--push-routes LIST] [--redirect-gateway] [--dns LIST] [--dns-domain D] [--client-to-client] [--duplicate-cn] [--mssfix N] [--max-clients N] [--auth-token-hours H] [--verb 1..4] [--migration abort\|remap_offset\|clear]` |
| 网络与服务 · 防火墙与转发命令弹窗 | `enterprise-vpn-server firewall --os windows\|linux\|darwin` |
| 网络与服务 · 运行环境与数据管理（开机自启开关） | `enterprise-vpn-server service autostart on\|off\|status` |
| 网络与服务 · 数据备份导出与导入恢复（`.zip`） | `enterprise-vpn-server backup export -o <路径.zip>`、`enterprise-vpn-server backup import <路径.zip>` |
| 网络与服务 · 彻底卸载与清理 | `enterprise-vpn-server uninstall --yes` |
| 账号管理（增删改查、启用/禁用、固定 IP、iroute、到期日） | `enterprise-vpn-server account list\|add\|edit\|enable\|disable\|del`（支持 `--password-stdin`、`--fixed-ip` / `--clear-fixed-ip`、`--iroutes` / `--clear-iroutes`、`--expires` / `--clear-expires`；启用/禁用或修改节点 `iroutes` 时自动同步生效 `server.ovpn`） |
| 客户端分发 · 保存连接参数（默认连接地址、配置标识名） | `enterprise-vpn-server settings show\|set [--public-host H \| --clear-public-host] [--profile-name NAME] [--json]` |
| 客户端分发 · 导出三端客户端（Windows / Linux / macOS）与 `.ovpn` | `enterprise-vpn-server export --platform windows-amd64\|linux-amd64\|darwin-arm64\|ovpn [--os OS --arch ARCH] [--host H] [--profile P] -o <路径>` |
| 会话与日志（在线列表、强制下线、日志尾部） | `enterprise-vpn-server sessions list [--json]`、`enterprise-vpn-server sessions kick (--user CN \| --addr IP:PORT)`、`enterprise-vpn-server logs [--lines N]` |

服务端守护进程与彻底卸载说明：
- **Windows**：`enterprise-vpn-server service install` 根据系统版本自动选择驱动（Windows 10 2004+ / Win11 / Server 2022+ 使用 WHQL 签名 `ovpn-dco`，Windows Server 2016 / 2019 自动使用 WHQL 签名 `tap-windows6`），校验并解压内置 OpenVPN 2.7.10 至共享目录 `C:\ProgramData\EnterpriseVPN\runtime\<指纹前16位>\`，经 `pnputil` 向系统驱动库注册驱动并调用 `tapctl` 创建服务端专属虚拟网卡 `EnterpriseVPN-Server`（与客户端 `EnterpriseVPN-Client` 网卡隔离，同机运行互不抢占）。随后将自身原子复制至 `C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-server.exe`（同时供 OpenVPN 通过 `auth-verify --data-dir <DataDir>` 回调），注册原生 Windows 服务 `EnterpriseVPN-Server`（声明 `Tcpip` 依赖，并开启含非崩溃失败在内的 SCM 自动重启恢复）。服务在 `KILL_ON_JOB_CLOSE` Job Object 中拉起并监督 `openvpn.exe --config "<DataDir>\config\server.ovpn" --dev-node "EnterpriseVPN-Server"`（TAP 兼容模式附加 `--disable-dco`），启动时清扫 `tmp/` 残留并校验进程与端口状态，运行中支持指数退避拉起与 20 MiB 日志轮转。
- **Linux**：释放并校验内置静态 OpenVPN 2.7.10 至 `/var/lib/enterprise-vpn/runtime/<指纹前16位>/`，将自身原子复制至 `/var/lib/enterprise-vpn/bin/enterprise-vpn-server`（服务运行与 `auth-verify --data-dir` 共用同一文件），生成 `/etc/systemd/system/enterprise-vpn-server.service`（`ExecStart` 指向 `/var/lib/enterprise-vpn/bin/enterprise-vpn-server service run --data-dir <DataDir>`，`KillMode=mixed`）并启用开机自启。`service run` 内置旧 PID 孤儿清理、8 秒启动稳定与端口归属校验、指数退避拉起，以及启动前、写诊断前和每 10 分钟的 20 MiB 单一权威日志轮转与 `tmp/` 定时清扫。
- **macOS**：校验并释放内置静态 OpenVPN 2.7.10 至 `/Library/Application Support/EnterpriseVPN/runtime/<指纹前16位>/`，将自身原子复制至 `/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-server`（服务运行与 `auth-verify --data-dir` 共用同一文件），生成 `/Library/LaunchDaemons/com.enterprisevpn.server.plist` 并通过 `plutil -lint` 校验（不立即加载，实际加载由 `service start` 或 `apply` 调用 `launchctl bootstrap system` 完成）。守护进程以 `enterprise-vpn-server service run` 监督子进程（开启开机自启时设置 `RunAtLoad=true` 与 `KeepAlive.SuccessfulExit=false`；关闭开机自启时设置 `RunAtLoad=false`、省略 `KeepAlive` 并调用 `launchctl disable` 彻底阻止重启自启），启动前自动清理遗留 PID 孤儿进程并校验监听端口归属，运行中执行 20 MiB 日志轮转与 `tmp/` 定时清扫。
- **开机自启开关**：`enterprise-vpn-server service autostart on|off|status` 与管理台「网络与服务 → 运行环境与数据管理」开关同步控制 Windows SCM 启动类型（自动/手动）、Linux `systemctl enable/disable` 或 macOS plist `RunAtLoad`。
- **数据备份导出与导入恢复**：管理台「网络与服务 → 运行环境与数据管理」及 CLI `enterprise-vpn-server backup export` / `backup import` 支持将 `pki/`、`users.csv`、`settings.json` 与 `config/server.ovpn` 打包导出为标准 `.zip` 离线备份，并支持事务性导入恢复（导入失败自动回滚，服务运行中自动重载配置）。
- **彻底卸载与清理（含清空前备份门禁）**：管理台执行「彻底卸载并清空数据」时，若检测到本机存在证书、账号或配置数据（含 `settings.json` / `config/server.ovpn`），将强制拦截（HTTP `412`）并要求在当前确认弹窗内完成一次实时 `.zip` 备份导出，由后端签发绑定数据内容指纹的一次性校验令牌解锁确认按钮（关闭弹窗会清空前端解锁状态；取消原生保存、浏览器下载未完成、未勾选本地保存确认、令牌超时或期间发生任意跨进程数据变更时服务端均拒绝清空）；无数据时后端仍会在跨进程锁内二次复核无并发新增数据后才执行清理。CLI 通过 `enterprise-vpn-server uninstall --yes` 执行（缺省 `--yes` 拒绝执行并提示先执行 `backup export`）。彻底卸载会停止并注销系统服务（`EnterpriseVPN-Server` / `enterprise-vpn-server.service` / `com.enterprisevpn.server`，容器或无 systemd 环境同样移除残留单元文件），清理服务宿主副本（及崩溃残留 `.bak-*`/`.ovpn-*.tmp`）、服务端专属虚拟网卡 `EnterpriseVPN-Server`、非共享托管运行时与整个服务端数据目录，清扫临时浏览器回退目录，并回收空子目录（`bin`、`runtime`、`sessions`、`run`、`logs` 等）与空品牌根目录。Windows 下遵循系统驱动库由操作系统统一托管原则，不从 DriverStore 删除内核驱动包（避免影响同机其他 VPN 软件，且卸载后网络连接与设备管理器中无任何虚拟网卡残留）；管理台 WebView2 渲染缓存 `%LOCALAPPDATA%\EnterpriseVPN\webview2-console`（采用与 Edge 一致的 `SYSTEM + Administrators + 当前用户` 受保护权限）在窗口退出时经句柄锚定有界重试清理，彻底卸载时同步清理残留目录（系统重启删除仅限于管理员锁定的 `C:\ProgramData\EnterpriseVPN\bin` 下托管可执行文件，不向用户可写目录登记重启删除）。Linux 同步清理外部 `logrotate` 配置，Linux 与 macOS 均在无客户端占用时清理共享运行时。
- **隔离离线模式**：`pki`、`account`、`settings`、`apply`、`logs`、`firewall`、`export` 与 `backup` 支持附加 `--offline` 并配合 `--data-dir` 与 `--openvpn-dir` 在隔离目录中渲染配置、导出产物或执行备份恢复，不修改宿主机服务与 ACL。

### 客户端 `enterprise-vpn-client`

服务端导出的单文件客户端已绑定端口、协议、CA 根证书、`tls-crypt` 静态密钥、目标平台 OpenVPN 2.7.10 引擎以及可选默认网关地址（留空时由终端首次连接填写，或通过 `--host` 指定）。在 Windows 上双击启动桌面界面时，先检查同配置实例是否已在后台或托盘运行：已运行则唤醒已有窗口并退出，不重复触发 UAC；未运行且非管理员时在建窗前自动发起 UAC 提权，取消则直接退出。Windows 客户端同样以 GUI 子系统与 `asInvoker` 清单编译，CLI 查询子命令可在普通终端直接执行（PowerShell 交互终端如需同步等待输出，可附加 `| Out-Host` 或使用 `Start-Process -Wait -NoNewWindow`）。

桌面端采用单实例模型，默认记住最近登录账号，登录页提供「记住密码」与「自动登录」联动选项（开启自动登录必先开启记住密码；认证失败或手动断开后停留在登录页，不循环重连）。Windows 客户端独占 `EnterpriseVPN-Client` 虚拟网卡，与服务端 `EnterpriseVPN-Server` 及宿主机其他 `ovpn-dco` / `tap-windows6` 虚拟网卡彼此隔离，互不影响；跨进程通过系统内核锁（Windows `Global\EnterpriseVPN_Tunnel` 互斥量、Unix `tunnel.lock` 文件锁）防止并发抢占。连接状态下关闭 Windows 窗口会最小化至系统托盘（支持左键单击唤出），未连接时关闭即退出且不驻留后台；窗口退出时自动清理 WebView2 渲染缓存，同时保留 `client/` 目录中的已保存凭据与网关设置。已连接页面展示虚拟 IP、上下行速率、服务端推送的 DNS / 搜索域、内网路由 CIDR 及连接日志；底栏「设置」抽屉提供开机自启开关（Windows 任务计划程序 `\EnterpriseVPN\Client-<slug>`、Linux XDG Autostart、macOS LaunchAgent）、按底层依赖排序的运行环境状态（`网卡驱动 → 虚拟网卡 → 本机记录`，并在「本机记录」内联提供「清除记录」按钮一键清空已保存账号、密码、自动登录与自定义网关），以及底部一键「卸载并清理本机数据」。

在终端或无人值守服务器/分支网关节点中，可通过 `connect` 前台建连、通过 `autostart` 管理桌面开机自启、通过 `service install` 注册命令行后台系统服务，也可通过 `uninstall` 命令行完成彻底清理。

```powershell
# 启动桌面图形界面
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe

# 查看内嵌配置、运行环境、开机自启、网关覆盖与本机凭据
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe status --json
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe env --json
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe autostart status --json
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe autostart enable
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe autostart disable
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe gateway show --json
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe gateway set --host vpn.example.com --port 1194
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe gateway reset
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe vault show --json
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe vault clear
.\enterprise-vpn-client-corp-vpn-windows-amd64.exe verify-profile

# 终端前台建连（交互输入密码自动关闭回显，管道场景使用 --pass-stdin；支持 --remember-pass / --auto-login；Ctrl+C 断开）
printf '%s\n' "$VPN_PASS" | sudo ./enterprise-vpn-client-corp-vpn-linux-amd64 connect --user ops.node01 --pass-stdin
printf '%s\n' "$VPN_PASS" | sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 connect --user ops.node01 --pass-stdin

# 无人值守网关节点注册为命令行后台系统服务（自动托管复制自身至受控系统 bin/ 目录）
Start-Process -Wait -NoNewWindow -FilePath ".\enterprise-vpn-client-corp-vpn-windows-amd64.exe" -ArgumentList "service","install","--user","branch.win-gw"
printf '%s\n' "$VPN_PASS" | sudo ./enterprise-vpn-client-corp-vpn-linux-amd64 service install --user branch.shanghai-gw --pass-stdin
printf '%s\n' "$VPN_PASS" | sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 service install --user branch.mac-gw --pass-stdin
sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 service status
sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 service restart
sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 service uninstall

# 客户端彻底卸载（关闭开机自启、移除虚拟网卡与运行环境、清空本机凭据与缓存）
sudo ./enterprise-vpn-client-corp-vpn-darwin-arm64 uninstall
```

#### 客户端 GUI 与 CLI 能力对照

| 客户端界面功能 | 对应 CLI 命令与参数 |
| :--- | :--- |
| 桌面接入窗口 / 查看内嵌网关、自启与运行时 | `enterprise-vpn-client` / `enterprise-vpn-client status [--json]` |
| 设置抽屉 · 开机自启开关 | `enterprise-vpn-client autostart status [--json] \| enable \| disable` |
| 修改或恢复默认接入网关地址与端口 | `enterprise-vpn-client gateway show [--json]`、`gateway set --host H [--port P]`、`gateway reset` |
| 查看或清除本机已保存登录凭据（及自定义网关） | `enterprise-vpn-client vault show [--json]`、`vault clear [--all]` |
| 发起安全接入与查看推送 DNS/路由（默认记住账号） | `enterprise-vpn-client connect [--host H] [--port P] [--user U] [--pass P \| --pass-stdin] [--remember-pass] [--auto-login]` |
| 「设置」抽屉 · 本机环境巡检（开机自启 / 网卡驱动 / 虚拟网卡 / 本机记录）与清除记录 | `enterprise-vpn-client env [--json]`、`enterprise-vpn-client vault clear --all` |
| 一键彻底卸载（开机自启、虚拟网卡、运行环境与本机数据） | `enterprise-vpn-client uninstall` |
| 无人值守节点命令行后台服务管理 | `enterprise-vpn-client service install\|start\|stop\|restart\|status\|uninstall` |
| 内嵌网关配置载荷完整性校验（macOS 同步校验 `LC_CODE_SIGNATURE`） | `enterprise-vpn-client verify-profile` |

客户端安全、DNS 注入与自愈机制：
- **三端开机自启托管（`AutostartManager`）**：开启桌面开机自启时，校验并托管复制自包含客户端至受控目录，以 `--autostart` 参数随用户登录拉起（Windows 已配置自动登录且托盘就绪时初始静默驻留托盘并自动发起连接，失败时自动弹出主窗口提示）；关闭自启或卸载时一并移除托管副本与自启项：
  - **Windows**：以管理员权限托管至 `C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-client-<slug>.exe`（`Administrators:F, SYSTEM:F, Users:RX` 严格 ACL 防提权篡改），注册任务计划程序 `\EnterpriseVPN\Client-<slug>`（`LogonTrigger` 绑定当前用户 SID、`InteractiveToken`、`RunLevel=HighestAvailable`，临时 XML 仅在受控目录创建并用完即删）。
  - **Linux**：托管至 `~/.config/enterprise-vpn/bin/enterprise-vpn-client-<slug>`（`0700`），写入 XDG Autostart `~/.config/autostart/enterprise-vpn-client-<slug>.desktop`。
  - **macOS**：托管至 `~/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-<slug>`（`0700`，校验 Mach-O 签名），注册用户级 LaunchAgent `~/Library/LaunchAgents/com.enterprisevpn.client.<slug>.plist`（`RunAtLoad=true`、`LimitLoadToSessionType=Aqua`）。
- **macOS 反向管理通道与 Linux/macOS 动态 DNS 注入**：macOS 客户端启动 `openvpn` 时采用反向 `--management-client` 连接客户端持有的本地回环监听套接字并附加 `Setpgid: true`；当客户端进程即便遭遇 `SIGKILL`（`kill -9`）强杀时，内核自动关闭监听套接字，触发 `openvpn` 监测管理连接 EOF 并主动退出、释放 `utun` 与路由，避免孤儿隧道进程残留。DNS 方面解析服务端下发的 `dhcp-option DNS` / `DOMAIN` 与 `route` / `redirect-gateway` 策略：macOS 通过原生 `scutil` 向 SystemConfiguration DynamicStore 写入 `State:/Network/Service/EnterpriseVPN-<slug>/DNS`（分流场景按 `SupplementalMatchDomains` 定向解析，全局转发场景自动配置主解析器）；Linux 优先通过 `systemd-resolved`（`resolvectl` 按隧道接口绑定分流域 `~<domain>` 或全局域 `~.`，断开或进程退出随接口自动撤销），无 `systemd-resolved` 且 `/etc/resolv.conf` 为常规文件时原子备份并接管，断开或异常重启后自动还原。若宿主机环境受限导致推送 DNS 注入失败（例如无 `resolvectl` 且 `/etc/resolv.conf` 为符号链接），客户端不中断 IP 隧道，但会在桌面端「已连接」卡片显示红色 DNS 降级警告横幅并在 CLI `connect` 终端输出 `[DNS 警告]`，避免误判为 DNS 已生效。
- **一键彻底卸载与共享运行时保护**：桌面端「卸载并清理本机数据」与 CLI `enterprise-vpn-client uninstall`（含纯 `root` SSH/自动化环境）统一清理开机自启项与托管副本、移除专属 `EnterpriseVPN-Client` 虚拟网卡、在无同机服务端或其他客户端占用时清理共享运行时目录并回收空品牌根目录，并清扫本机凭据库、孤立实例锁/套接字、崩溃残留临时文件与 WebView2 缓存（WebView2 缓存经句柄锚定有界重试清理，重启删除仅限于管理员锁定的 `C:\ProgramData\EnterpriseVPN\bin` 托管程序副本）；Windows 下仅删除 `EnterpriseVPN-Client` 虚拟网卡设备与受管文件，不从 Windows DriverStore 删除驱动包，彻底避免误伤同机其他 VPN 软件。
- **内存凭据与本机凭据库**：建连前核验本地管理端口已建立连接对端 PID 与拉起的 `openvpn` 子进程一致，随后通过本地内存管理通道提交账号与密码，不生成 OpenVPN `--auth-user-pass` 临时密码文件。客户端默认记住最近使用的账号；勾选记住密码或自动登录时，Windows 使用本机 DPAPI（`CryptProtectData`）加密存储，Linux 保存于 `~/.config/enterprise-vpn/client`、macOS 保存于 `~/Library/Application Support/EnterpriseVPN/client`（Unix 下以 `0600` 属主独占文件存放，通过 `OpenAnchoredUnixDir` 锚定校验目录属主与权限，拒绝符号链接或第三方预建目录；未接入外部 Keychain/Secret Service，适用于受保护的单用户/专用账户环境）。无人值守系统服务凭据同样按平台采用受保护文件存储（Windows 为 `SYSTEM`/`Administrators` 受保护 ACL，Linux/macOS 为 `root:root` `0600` 独占文件）。
- **保活、切网看门狗与 `HALT` 熔断**：客户端生效配置与标准 `.ovpn` 均内建 `connect-retry 2 10`（搭配服务端 `keepalive 10 30` 实现 1–10 秒断网或重启快速恢复）。遇到休眠唤醒、Wi-Fi/蜂窝切换或网关重启时自动重连（`hold off` + 内存凭据重认证与 `1s -> 2s -> 5s -> 10s -> 30s` 指数退避，并内置重连看门狗在全局转发卡死时自动回收重启隧道进程、在 Windows 更新后自动启用被禁用虚拟网卡）；当遭遇账号禁用/改密（`AUTH_FAILED`）、同账号异地顶号（`HALT,SESSION_REPLACED`）或管理员踢下线（`HALT,ADMIN_KICK`）时，桌面端、`connect` 前台模式与 `service run` 守护模式均触发熔断并立即停止自动重连，避免出现循环互踢。

## 数据契约与安全基线

### 服务端目录与运行时释放边界

服务端默认使用机器级固定目录（Windows `C:\ProgramData\EnterpriseVPN\server`、Linux `/var/lib/enterprise-vpn/server`、macOS `/Library/Application Support/EnterpriseVPN/server`，支持 `--data-dir` 覆盖）。Windows 下 WebView2 渲染缓存存放于 `%LOCALAPPDATA%\EnterpriseVPN\webview2-console`（管理台）与 `%LOCALAPPDATA%\EnterpriseVPN\webview2-client`（客户端），与业务数据及 `client/` 凭据目录分离：窗口退出时自动清理渲染缓存（不影响 `client/` 中已保存的凭据与网关设置），彻底卸载时同步清理残留目录。

```text
<data_dir>/
├─ config/               # server.ovpn、同步证书与 ccd/ 派生目录
├─ log/                  # server.log（自动 20 MiB 轮转）与 openvpn-status.log
├─ users.csv             # 无 BOM UTF-8 六列账号表（账号与节点子网事实源）
├─ active_sessions.json  # 同账号并发互斥与离线顶号追踪账本（上限 4 MiB；损坏或超限时 fail-closed 并在报错中给出文件路径，核查后可删除并重启服务重建）
├─ management.pw         # 本地 127.0.0.1:7505 管理接口随机口令
├─ tmp/                  # OpenVPN via-file 凭据传递专用隔离临时目录（守护启动前与定时自动清扫）
├─ pki/                  # ca.key、ca.crt、server.key、server.crt、ta.key
├─ backup/               # PKI 覆盖、证书续签与配置修改前的备份目录（pki-renew-* 保留最近 5 份，server.ovpn-* 保留最近 10 份）
└─ settings.json         # 本地偏好（openvpn_dir、public_host、profile_name）
```

三端服务端配置文件与日志路径统一收敛于 `<data_dir>` 下：配置写入 `<data_dir>/config/server.ovpn`，日志写入 `<data_dir>/log/server.log`（受控系统目录内不触碰外部目录）；服务端程序副本统一存放于机器级 `bin/enterprise-vpn-server[.exe]`，既作为系统服务宿主也作为 OpenVPN `auth-verify --data-dir <data_dir>` 的回调入口。管理台以已部署的 `server.ovpn` 为唯一网络配置事实源，支持 14 项网络参数与节点回程路由的完整导入导出；应用配置、PKI 初始化或重启服务失败时自动回滚 `server.ovpn`、`users.csv`、`ccd/` 并恢复先前服务状态；检测到草稿未应用或配置偏移时阻断客户端导出。备份归档（`.zip`）包含 CA 与服务端私钥：Windows 管理台原生保存与三端 CLI `enterprise-vpn-server backup export -o <路径>` 均自动收紧为属主/管理员独占权限（Windows 受保护 DACL / Unix `0600`）；Linux / macOS 浏览器下载模式下，下载文件权限由浏览器与用户 `umask` 决定，如需严格 `0600` 属主独占落盘，建议直接通过管理员或 `root` 终端执行 CLI `backup export -o`。

运行时释放权限隔离与完整性校验：
- **Windows**：对内嵌官方 OpenVPN 2.7.10 与 WHQL 签名驱动压缩包校验 SHA-256，解压至服务端与客户端共享的 `C:\ProgramData\EnterpriseVPN\runtime\<指纹前16位>\`；按操作系统版本号自动选择 `ovpn-dco` 2.8.15.0（Windows 10 2004+ / Win11 / Server 2022+，Build ≥ 19041）或 `tap-windows6` 9.27.0.0（Windows Server 2016 / 2019 等旧版本自动附带 `--disable-dco` 启动参数，保持配置跨版本通用），经 `pnputil` 注册驱动并以 `tapctl` 准备服务端专属 `EnterpriseVPN-Server` 网卡（卸载时移除专属虚拟网卡并清理非共享运行环境，系统驱动库交由 Windows 统一托管）；服务宿主二进制 `C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-server.exe` 与数据目录 ACL 均采用语言无关 Well-Known SID（`*S-1-5-32-544` Administrators、`*S-1-5-18` SYSTEM）无继承锁定并拒绝 NTFS 重解析点；`pki/` 与 `backup/` 仅管理员与 SYSTEM 可访问。
- **Linux**：`euid == 0` 时仅释放至 root 专属锁定目录 `/var/lib/enterprise-vpn/runtime/<指纹前16位>/`，逐级以 `Lstat` 与 `O_NOFOLLOW` 核验每层路径非符号链接、`Uid == 0` 且无组/全局写权限，拒绝在 `/tmp` 或用户可写目录释放或执行；非 root 读取版本号等只读场景仅释放至当前有效 UID 专属缓存目录。目标 `openvpn` 属主、权限与 SHA-256 一致时直接复用（避免 `ETXTBSY`），否则写入同目录随机临时文件、流式校验 SHA-256、设权、`fsync` 后原子替换。
- **macOS**：`euid == 0` 时仅释放至 root 专属锁定目录 `/Library/Application Support/EnterpriseVPN/runtime/<指纹前16位>/`，逐级以 `Lstat` 与 `O_NOFOLLOW` 核验每层路径非符号链接、`Uid == 0` 且无组/全局写权限；非 root 只读查询或引导提权前使用 `~/Library/Caches/EnterpriseVPN/runtime` 专属缓存目录，释放流程与 Linux 同等执行 SHA-256 流式校验、`fsync` 与原子替换。

### 无 BOM 六列 `users.csv` 契约

`users.csv` 必须采用无 BOM UTF-8 编码，表头固定为 `username,password_hash,enabled,fixed_ip,expires_at,iroutes`。任何列缺失、含 BOM、用户名重复或字段不合法都会触发整表拒绝。

| 列名 | 格式与校验规则 |
| :--- | :--- |
| `username` | `1–64` 位小写字母、数字及 `._-`，须以小写字母或数字开头且不以 `.` 结尾；禁止 OpenVPN 保留名（`default`/`undef`/`server`/`ca`/`client`/`all`）与 Windows 设备保留名 |
| `password_hash` | `pbkdf2_sha256$<100000..5000000>$<salt_hex>$<digest_hex>`，默认 `600000` 次迭代与 16 字节随机盐；新建/重置密码要求至少 12 位字符 |
| `enabled` | `1`（启用）或 `0`（禁用） |
| `fixed_ip` | 当前 VPN 虚拟网段静态保留池内的 IPv4 地址；留空表示由动态池分配 |
| `expires_at` | 本地日历日 `YYYY-MM-DD`，到期当天有效，次日零点后失效；留空表示长期有效 |
| `iroutes` | 分支节点下挂的 RFC 1918 内网子网（`/8 ~ /30` 主机位归零 CIDR），多条以 `;` 分隔，单账号最多 16 条 |

`enterprise-vpn-server auth-verify --data-dir <数据目录> <凭据文件>` 严格从指定数据目录（或环境变量 `OVPN_AUTH_DATA_DIR` / 兼容回退同目录）读取 `users.csv`，打开文件前后执行 `Lstat` + `O_NOFOLLOW` / 祖先重解析点校验 + `f.Stat()` + `os.SameFile` + 单硬链接（`Nlink == 1`）校验，拦截符号链接、硬链接与管道替换。针对 OpenVPN 每小时 `reneg-sec` 的内存态 `auth-gen-token` 续签（令牌密钥仅驻留 OpenVPN 进程内存，服务重启、重装或恢复备份后自动失效），若环境变量 `session_state` 为 `Authenticated` 且密码为 `SESS_ID_AT_*` 会话令牌，直接毫秒级同步核验账号启用状态与有效期，无需重做 PBKDF2 校验（若账号已禁用或已过期则立即拒绝）；密码登录由 `auth-verify` 同步完成恒定时间 PBKDF2-HMAC-SHA256 与会话账本核验，仅在未开启 `duplicate-cn`、新登录通过且存在 `auth_control_file` 时拉起独立 `auth-evict` 子进程（返回退出码 `2`），通过管理接口向同账号旧设备下发 `client-kill <CID> HALT,SESSION_REPLACED` 后再以无 `O_CREAT` / `OPEN_EXISTING` 方式写回 `"1"`（绝不重建已被 OpenVPN 删除的临时控制文件）；管理员禁用账号、重置密码、到期或执行「强制下线」时下发 `HALT,ADMIN_KICK` 立即断开目标会话。

`ccd/<username>` 由系统依据 `users.csv` 全量同步并清理冗余文件。仅启用且未过期账号的 `iroutes` 写入 `server.ovpn` 顶层 `route` 与 `push "route ..."`，配置 `fixed_ip` 或 `iroutes` 的账号同步生成对应 `ccd/<username>` 文件。

### 虚拟网段与地址池切分

服务端支持主机位归零的 RFC 1918 `/16 ~ /24` 私有网段（默认 `10.8.0.0/24`）。第 `1` 个主机地址固定为服务端网关，其余可用客户端地址（`total - 3`）切分为静态保留池与动态分配池：

- 静态保留池偏移为 `[2, static_end]`：`/24` 网段下 `static_end = 99`；`/16 ~ /23` 网段下 `static_end = min(max(99, total / 4 - 1), 4095)`。
- 动态分配池偏移为 `[static_end + 1, total - 2]`，通过 `server ... nopool` 配合 `ifconfig-pool` 写入 `server.ovpn`。
- `max-clients` 上限为 `min(4096, total - 3)`，与网段实际可用客户端地址数一致。

| 虚拟网段 | 服务端网关 | 静态保留池 | 动态分配池 | 可用客户端数 / 并发上限 |
| :--- | :--- | :--- | :--- | :--- |
| `10.8.0.0/24` | `10.8.0.1` | `10.8.0.2 – 10.8.0.99` | `10.8.0.100 – 10.8.0.254` | 253（静态 98 + 动态 155）/ 253 |
| `10.8.0.0/23` | `10.8.0.1` | `10.8.0.2 – 10.8.0.127` | `10.8.0.128 – 10.8.1.254` | 509 / 509 |
| `10.8.0.0/22` | `10.8.0.1` | `10.8.0.2 – 10.8.0.255` | `10.8.1.0 – 10.8.3.254` | 1,021 / 1,021 |
| `10.8.0.0/16` | `10.8.0.1` | `10.8.0.2 – 10.8.15.255` | `10.8.16.0 – 10.8.255.254` | 65,533 / 4,096 |

切换虚拟网段导致既有 `fixed_ip` 越界时，支持中止（`abort`）、按相对主机偏移平移（`remap_offset`）或清空冲突固定 IP（`clear`）三种迁移策略。

### 传输加密、保活重连与单文件载荷格式

服务端使用纯 Go 生成的 ECDSA P-256 证书链与 2048-bit `tls-crypt` 静态密钥（OpenVPN `auth-gen-token` 会话令牌密钥仅驻留进程内存，服务重启、重装或恢复备份后自动失效）：CA 根证书主题为 `CN=OpenVPN-CA`（10 年，3650 天，`pathlen:0`），服务端证书主题为 `CN=server`（825 天，受 CA 到期日上限约束，含 `SAN=DNS:server` 与 `serverAuth`）。三端守护进程（`enterprise-vpn-server service run`）在启动前与每 1 小时轻量巡检证书状态：剩余 7–30 天时仅在本机凌晨 03:00–05:00 维护窗自动轮换服务端私钥、同步配置目录并重载隧道；剩余 ≤7 天、已过期或密钥不匹配时立即紧急续签；同步或重载失败时自动从 `backup/pki-renew-*` 事务回滚旧证书并恢复服务，同时保留最近 5 份续签备份。续签过程保持 CA 与 `ta.key` 不变，已分发的客户端免重装；当 CA 根证书剩余有效期 ≤90 天时，服务端日志（每日一条）与管理台顶栏/总览卡片自动发出临期提示，提醒提前规划重建 PKI 并重新分发客户端。

控制通道限定 `tls-version-min 1.3`、`tls-groups X25519:secp256r1` 与 `dh none`；数据通道限定 `AES-256-GCM:AES-128-GCM`；服务端写入 `keepalive 10 30`，客户端模板与标准 `.ovpn` 写入 `connect-retry 2 10`。默认关闭 `client-to-client` 以保持终端隔离，开启节点互通时仅写入 `client-to-client`（`ovpn-dco`、`tap-windows6` 与 `utun` 均原生支持，依赖宿主机 IPv4 转发与虚拟网段互访放行规则）。其余可配项包括监听端口、协议（`udp`/`tcp`）、绑定监听 IP（IPv6 自动切换 `udp6`/`tcp6-server`）、最多 32 条推送内网路由、`redirect-gateway`（与 DNS 同时启用时自动附加 `push "block-outside-dns"`）、最多 4 个 IPv4 DNS 与 RFC 1123 搜索域、`duplicate-cn`、`mssfix`（UDP 默认 `1400`，TCP 强制 `0`）、`max-clients`、`auth-gen-token`（`1..168` 小时，`external-auth`）及日志级别 `verb`（`1..4`）。

单文件客户端配置载荷采用定长尾帧结构：`[UTF-8 JSON] + [uint32 LE 长度] + [32 字节 SHA-256] + [16 字节魔数 OVPNMGR_CLIENTV1]`：
- **Windows (PE)** 与 **Linux (ELF)**：直接附加于可执行文件尾部。
- **macOS (`darwin/arm64` Mach-O)**：将配置帧内联写入 `__LINKEDIT` 段末尾（`LC_CODE_SIGNATURE` 之前），由纯 Go 扩展 `__LINKEDIT` `filesize`/`vmsize` 并重新计算覆盖全文件（含配置帧）的 4 KiB 页 SHA-256 `LC_CODE_SIGNATURE`（`CS_ADHOC`）；读取器在检测到 64 位 Mach-O 时强制先通过纯 Go 校验器验证代码签名结构与页哈希且仅允许从签名之前读取载荷，拒绝签名后尾部追加伪造载荷（在 Windows / Linux / macOS 任意宿主机均可跨平台导出并通过结构与哈希校验；真机 Apple Silicon 上 `AMFI` / `codesign --verify --strict` 以 macOS 实机验收为准）。

## 防火墙、云安全组与内核转发配置

程序不自动修改操作系统防火墙、云安全组或内核路由表。部署完成后，须在服务端宿主机及云服务器控制台安全组入站放行监听端口，并按需开启 IPv4 转发与源地址转换（以默认 `UDP 1194` 与 `10.8.0.0/24` 网段为例；可通过管理台「防火墙命令」弹窗或 `enterprise-vpn-server firewall --os windows|linux|darwin` 按当前配置动态生成，Linux 提供 `ufw` / `firewalld` / `iptables` 三套命令，macOS 默认无端口拦截防火墙，仅在开启转发或 NAT 时生成 `sysctl`/`pf` 命令）。

### Windows Server（管理员 PowerShell）

```powershell
# 放行 OpenVPN 服务端入站端口
netsh advfirewall firewall add rule name="EnterpriseVPN-Service-UDP-1194" dir=in action=allow protocol=UDP localport=1194

# 开启网卡与持久化注册表 IPv4 转发
Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1

# 开启节点互通（client-to-client）时放行虚拟网段内部互访
netsh advfirewall firewall add rule name="EnterpriseVPN-ClientToClient" dir=in action=allow remoteip=10.8.0.0/24 localip=10.8.0.0/24

# 目标内网未配置回程静态路由或开启全局流量转发时配置 NAT
New-NetNat -Name "EnterpriseVPN-NAT" -InternalIPInterfaceAddressPrefix "10.8.0.0/24"
```

### Linux（root 终端）

按发行版所用防火墙工具三选一执行（以下命令均可通过 `enterprise-vpn-server firewall --os linux` 或管理台弹窗按当前配置生成）：

**Ubuntu / Debian（`ufw`）**：

```bash
# 放行 OpenVPN 服务端入站端口
ufw allow 1194/udp

# 开启 Linux 内核 IPv4 转发并持久化（推送路由、全局转发、节点 iroute 或节点互通必需）
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf
sysctl --system

# 开启节点互通（client-to-client）时放行虚拟网段内部互访
ufw route allow from 10.8.0.0/24 to 10.8.0.0/24
iptables -I FORWARD -s 10.8.0.0/24 -d 10.8.0.0/24 -j ACCEPT

# 放行隧道转发并配置源地址转换 NAT（将 <出口网卡> 替换为实际网卡名，如 eth0）
ufw route allow from 10.8.0.0/24
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o <出口网卡> -j MASQUERADE
```

**CentOS / RHEL / Rocky（`firewalld`）**：

```bash
# 放行 OpenVPN 服务端入站端口
firewall-cmd --permanent --add-port=1194/udp

# 开启节点互通（client-to-client）时放行虚拟网段内部互访
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.8.0.0/24" destination address="10.8.0.0/24" accept'

# 配置源地址转换 NAT（masquerade）并重载规则
firewall-cmd --permanent --add-masquerade
firewall-cmd --reload

# 开启 Linux 内核 IPv4 转发并持久化
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf
sysctl --system
```

**通用（`iptables`）**：

```bash
# 放行 OpenVPN 服务端入站端口
iptables -I INPUT -p udp --dport 1194 -j ACCEPT

# 开启 Linux 内核 IPv4 转发并持久化
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-openvpn-forward.conf
sysctl --system

# 开启节点互通（client-to-client）时放行虚拟网段内部互访
iptables -I FORWARD -s 10.8.0.0/24 -d 10.8.0.0/24 -j ACCEPT

# 放行隧道转发并按需配置源地址转换 NAT（将 <出口网卡> 替换为实际网卡名，如 eth0）
iptables -I FORWARD -s 10.8.0.0/24 -j ACCEPT
iptables -I FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o <出口网卡> -j MASQUERADE
```

### macOS（管理员终端）

macOS 默认未启用按端口拦截的防火墙：在未配置推送路由、全局转发、节点 `iroute` 且未开启节点互通（`client-to-client`）时，无需在系统内执行端口放行或 `pf` 命令，只需在路由器或云安全组放行 `UDP 1194` 端口（如手动开启了系统「防火墙」，允许服务端程序入站即可）。仅在开启节点互通或需要转发 / NAT 时执行以下命令：

```bash
# 开启 macOS 内核 IPv4 转发（开启节点互通、推送路由、全局转发或节点 iroute 时必需）
sudo /usr/sbin/sysctl -w net.inet.ip.forwarding=1

# 需要源地址转换 NAT 时，写入 pf 锚点规则（将 en0 替换为实际出口网卡，可通过 route -n get default 查看）
# 若同时开启 client-to-client，可在锚点规则末尾追加 pass quick from 10.8.0.0/24 to 10.8.0.0/24
printf 'nat on en0 from 10.8.0.0/24 to any -> (en0)\npass in proto udp from any to any port 1194\n' | sudo tee /etc/pf.anchors/enterprisevpn

# 在 /etc/pf.conf 中挂载 nat-anchor "enterprisevpn" 与 load anchor "enterprisevpn" from "/etc/pf.anchors/enterprisevpn" 后执行：
sudo /sbin/pfctl -f /etc/pf.conf && sudo /sbin/pfctl -e
```

## 构建与验收

### 构建环境要求

- Windows x64 构建主机（只读采集本机已安装的官方微软签名 OpenVPN 与 `ovpn-dco` / `tap-windows6` 驱动文件，不修改宿主机服务状态）
- **Windows 构建缓存与资产固定校验**：仓库内已缓存经 SHA-256 固定校验的 Windows（`client_runtime_win64.zip`）、Linux（`runtime_linux_amd64.zip`）与 macOS（`runtime_darwin_arm64.zip`）离线运行时压缩包；`scripts/build.ps1` 默认复核三端缓存与固定 SHA-256，如需重新采集或替换，可通过 `-WindowsOpenVPNDir` / `-TapDriverDir`、`-SyncFromWSL`、`-LinuxOpenVPN` / `-LinuxLicense` / `-LinuxOpenVPNSHA256` / `-LinuxLicenseSHA256` 或 `-DarwinOpenVPN` / `-DarwinLicense` / `-DarwinOpenVPNSHA256` / `-DarwinLicenseSHA256` 指定来源并同步校验架构与摘要。
- Go `1.23.4`（设置 `CGO_ENABLED=0`、`GOTOOLCHAIN=local`）

### 三端构建与黑盒验收

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

构建脚本按序执行以下步骤，任一环节失败立即终止并在退出前清理临时 `.syso`、`build/` 与模板缓存：

1. 调用 `internal/buildtool/packruntime` 只读采集官方 Windows OpenVPN 与 `ovpn-dco` / `tap-windows6` 驱动，并校验 Linux 与 macOS（`darwin/arm64`）静态运行时压缩包 SHA-256。
2. 执行全仓 `go test -count=1 -gcflags="all=-d=checkptr=1" ./...`，并在 `windows/amd64`、`linux/amd64` 与 `darwin/arm64` 三个目标平台上运行 `go vet ./...`。
3. 调用 `internal/buildtool/genres` 生成纯 Go 渲染的多分辨率盾牌图标、`PerMonitorV2` Manifest 与 `1.0.0.0` 中文 PE `VERSIONINFO` 资源。
4. 以 `CGO_ENABLED=0 -trimpath -buildvcs=false` 在临时 `build/` 目录编译 Windows、Linux 与 macOS（`darwin/arm64`）客户端内部模板并校验 Mach-O 代码签名，嵌入服务端后交叉编译三端 `enterprise-vpn-server` 至 `dist/`。
5. 核验 `dist/windows-amd64/enterprise-vpn-server.exe`（PE32+ `WINDOWS_GUI` Subsystem=2）、`dist/linux-amd64/enterprise-vpn-server`（ELF x86_64）与 `dist/darwin-arm64/enterprise-vpn-server`（Mach-O arm64 与 `LC_CODE_SIGNATURE`），并在隔离的 `%TEMP%` 目录中执行无宿主机副作用的黑盒验收：校验 PE `VersionInfo`、`--version`、`--help`、自启/卸载子命令参数防护、`verify-bundle`、离线 `pki init` / `account add` / `account edit` / `settings set` / `apply`（核验 `server.ovpn` 含 `keepalive 10 30` 与 `client-to-client` 且无冗余选项）/ 三平台 `firewall` / 三端（含空网关导出）及标准 `.ovpn` 导出（核验含 `connect-retry 2 10`）、导出 `darwin-arm64` Mach-O `LC_CODE_SIGNATURE` 复核、客户端 `verify-profile` / `verify-client` / `--help` 与 `auth-verify` 正反凭据校验。

### 常用开发检查命令

```powershell
$env:CGO_ENABLED = "0"
$env:GOTOOLCHAIN = "local"

# 运行全仓单元测试并查看核心包覆盖率
go test -count=1 ./...
go test -count=1 -cover ./internal/domain ./internal/authverify

# 三端交叉静态检查
$env:GOOS = "windows"; $env:GOARCH = "amd64"; go vet ./...
$env:GOOS = "linux";   $env:GOARCH = "amd64"; go vet ./...
$env:GOOS = "darwin";  $env:GOARCH = "arm64"; go vet ./...
```
