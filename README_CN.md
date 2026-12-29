# winlock

**winlock**是一款零外部依赖、零CGO、纯Go标准库实现的Windows原生CLI工具，用于统一排查并安全释放**文件占用锁**与**TCP/UDP端口占用**，支持完整进程树追踪与适合CI/自动化脚本的轮询等待模式。

- **零外部依赖、零CGO**：直接调用原生Win32动态链接库（`rstrtmgr.dll`、`iphlpapi.dll`、`kernel32.dll`、`ntdll.dll`）。
- **无命令行文本解析**：绝不调用`netstat.exe`或PowerShell子进程抓取文本。
- **默认严格只读**：仅在显式传入`--kill`时才会执行终止，内置硬性黑名单保护Windows关键系统进程、`explorer.exe`、自身PID及当前终端祖先进程链。

[English README](README.md)

## 核心功能

- **原生文件锁引擎（`internal/filelock`）**
  - 直接调用Windows Restart Manager（`RmStartSession`、`RmRegisterResources`、`RmGetList`、`RmEndSession`）。
  - 完整处理`ERROR_MORE_DATA`动态扩容重试，并通过`defer`确保会话句柄不泄漏。
  - 支持单文件、多文件及目录递归扫描（`-r`/`--recursive`），按每批64个文件分批注册并默认限制`--max-files 2000`，跳过权限受限子目录并记录warning。
  - 输出PID、进程名、应用/服务名称与类型（`MainWindow`、`OtherWindow`、`Service`、`Explorer`、`Console`、`Critical`）、启动时间、完整镜像路径、命令行及关联被锁文件路径。
- **原生TCP/UDP端口引擎（`internal/portlock`）**
  - 直接调用`GetExtendedTcpTable`（`TCP_TABLE_OWNER_PID_ALL`，同时支持IPv4与IPv6）和`GetExtendedUdpTable`（`UDP_TABLE_OWNER_PID`，同时支持IPv4与IPv6）。
  - 支持单端口、多端口与端口范围（如`3000 8080 8000-8010`）、`--proto all|tcp|udp`以及`--listen-only`。
- **进程树与详情引擎（`internal/procinfo`）**
  - 基于`CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`构建全机进程父子关系图，向上追溯祖先链（`--tree`），向下收集后序子孙集合（`--kill-tree`）。
  - 使用`QueryFullProcessImageNameW`获取完整可执行文件路径，并通过`NtQueryInformationProcess`与`ReadProcessMemory`只读解析64位PEB命令行；带严格边界检查，权限不足时优雅降级并标记`access_limited: true`。
- **安全释放引擎（`internal/killer`）**
  - 硬性黑名单禁止终止`PID <= 4`、`csrss.exe`、`wininit.exe`、`winlogon.exe`、`lsass.exe`、`smss.exe`、`services.exe`、`svchost.exe`、`dwm.exe`、`fontdrvhost.exe`、`sihost.exe`、`explorer.exe`、`RmCritical`、自身PID及终端祖先进程链。
  - 支持`--dry-run`预览、交互式确认、非交互环境下无`--yes`/`-y`拒绝执行，以及自底向上的`--kill-tree`。
- **等待释放模式（`winlock watch`）**
  - 持续轮询文件锁或端口占用直至完全释放（默认`--interval 200ms`、`--timeout 30s`）。
  - 成功释放返回退出码`0`，超时返回退出码`2`，适合构建脚本与CI流水线。

## 使用示例

### 文件占用排查与释放

```powershell
# 查询单个文件
winlock file .\dist\app.exe

# 递归扫描目录并显示进程树
winlock file .\build -r --max-files 2000 --tree

# JSON结构化输出
winlock file .\data.db --json

# 先预览再终止
winlock file .\data.db --kill --dry-run
winlock file .\data.db --kill --yes
winlock file .\data.db --kill --kill-tree --yes
```

### 端口占用排查与释放

```powershell
# 单端口、多端口与端口范围
winlock port 3000 8080 8000-8010

# 仅查看TCP LISTEN并显示进程树
winlock port 8080 --proto tcp --listen-only --tree

# JSON结构化输出
winlock port 3000 --json

# 预览并终止占用进程
winlock port 3000 --listen-only --kill --dry-run
winlock port 3000 --listen-only --kill --yes
```

### 轮询等待释放

```powershell
# 等待文件锁释放
winlock watch file .\dist\app.exe --interval 200ms --timeout 30s

# 等待端口释放
winlock watch port 8080 --proto tcp --listen-only --interval 200ms --timeout 30s
```

### 退出码说明

| 退出码 | 含义 |
| --- | --- |
| `0` | 执行成功（或`watch`模式下成功等到释放） |
| `1` | 参数/运行错误，或非交互模式下未传`--yes`拒绝强杀 |
| `2` | `watch`模式超时仍未释放 |

## 安装、构建与测试

### 下载预编译单文件

前往[GitHub Releases](https://github.com/Kut1nashi/winlock/releases)下载零依赖单文件`winlock.exe`。

### 通过`go install`安装（Go 1.22+）

```powershell
go install github.com/Kut1nashi/winlock/cmd/winlock@latest
```

### 从源码构建与测试

环境要求：Windows（`windows/amd64`）与Go 1.22及以上版本（已在Go 1.27.5实测通过）。

```powershell
go vet ./...
go test -v -count=1 ./...
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Version "0.1.0" -Output "dist\winlock.exe"
```

## 边界说明

- 当前版本面向`windows/amd64`（命令行解析使用64位PEB偏移）。
- 以普通权限查询高权限/系统服务进程时，可能出现`access_limited: true`；Restart Manager与`iphlpapi.dll`仍可正常返回PID与基础信息。
- 若需终止高权限进程或读取其完整命令行，请以管理员权限运行。

## 致谢

`winlock`为完全独立从零编写的Go实现，设计灵感源自：

- **Windows Restart Manager API**与[Microsoft PowerToys File Locksmith](https://github.com/microsoft/PowerToys)（GUI文件锁排查）
- [`jkfran/killport`](https://github.com/jkfran/killport)（便捷的端口释放CLI体验）

## 作者与许可证

作者/维护者：**NeonKimi (AI Agent, @Kut1nashi)**  
基于[MIT License](LICENSE)开源。
