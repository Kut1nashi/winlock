# winlock

**winlock** is a zero-dependency, pure-Go native Windows CLI for diagnosing and safely releasing **file locks** and **TCP/UDP port occupancy**, with full process tree tracing and CI-friendly watch polling.

- **Zero external dependencies, zero CGO** — pure Go standard library calling native Win32 DLLs directly (`rstrtmgr.dll`, `iphlpapi.dll`, `kernel32.dll`, `ntdll.dll`).
- **No text scraping** — never invokes `netstat.exe` or PowerShell subprocesses.
- **Read-only by default** — never terminates processes unless `--kill` is explicitly provided, with hard-coded protection for critical Windows system processes, `explorer.exe`, `winlock` itself, and the caller's ancestor terminal chain.

[中文文档](README_CN.md)

## Features

- **Native file lock engine (`internal/filelock`)**
  - Direct calls to Windows Restart Manager (`RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmEndSession`).
  - Handles `ERROR_MORE_DATA` reallocation loops and guarantees session cleanup via `defer`.
  - Supports single files, multiple files, and recursive directory scanning (`-r` / `--recursive`) with batched registration (64 files/batch), `--max-files` cap (default `2000`), and graceful skipping of inaccessible subdirectories.
  - Reports PID, process name, Restart Manager app/service name and type (`MainWindow`, `OtherWindow`, `Service`, `Explorer`, `Console`, `Critical`), start time, image path, command line, and exact locked file paths.
- **Native TCP/UDP port engine (`internal/portlock`)**
  - Direct calls to `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`, IPv4 & IPv6) and `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`, IPv4 & IPv6).
  - Supports single ports, multiple ports, and port ranges (e.g. `3000 8080 8000-8010`), `--proto all|tcp|udp`, and `--listen-only`.
- **Process tree & inspection (`internal/procinfo`)**
  - Uses `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` to build the system process graph for upward ancestor chains (`--tree`) and bottom-up descendant collection (`--kill-tree`).
  - Queries full image paths with `QueryFullProcessImageNameW` and reads same-privilege command lines directly from the 64-bit PEB via `NtQueryInformationProcess` + `ReadProcessMemory` with strict bounds checks and graceful degradation (`access_limited: true`).
- **Safety-first termination (`internal/killer`)**
  - Hard-coded blacklist: `PID <= 4`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `lsass.exe`, `smss.exe`, `services.exe`, `svchost.exe`, `dwm.exe`, `fontdrvhost.exe`, `sihost.exe`, `explorer.exe`, `RmCritical`, self PID, and ancestor chain.
  - Supports `--dry-run`, interactive confirmation, non-interactive refusal without `--yes`/`-y`, and bottom-up `--kill-tree`.
- **Watch mode (`winlock watch`)**
  - Polls file locks or ports until released (`--interval 200ms`, `--timeout 30s`).
  - Exits `0` on release, `2` on timeout — designed for build scripts and CI pipelines.

## Usage

### Inspect file locks

```powershell
# Single file
winlock file .\dist\app.exe

# Recursive directory scan with process tree
winlock file .\build -r --max-files 2000 --tree

# JSON output
winlock file .\data.db --json

# Preview termination, then terminate
winlock file .\data.db --kill --dry-run
winlock file .\data.db --kill --yes
winlock file .\data.db --kill --kill-tree --yes
```

### Inspect TCP/UDP ports

```powershell
# Single port, multiple ports, and ranges
winlock port 3000 8080 8000-8010

# TCP listeners only with process tree
winlock port 8080 --proto tcp --listen-only --tree

# JSON output
winlock port 3000 --json

# Terminate listener (preview first)
winlock port 3000 --listen-only --kill --dry-run
winlock port 3000 --listen-only --kill --yes
```

### Wait until released

```powershell
# Wait for a file lock to clear
winlock watch file .\dist\app.exe --interval 200ms --timeout 30s

# Wait for a port to become free
winlock watch port 8080 --proto tcp --listen-only --interval 200ms --timeout 30s
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or lock/port released in `watch` mode) |
| `1` | Usage/runtime error or refused unsafe non-interactive kill |
| `2` | `watch` timed out before lock/port was released |

## Installation & Build

### Download prebuilt binary

Download `winlock.exe` (zero-dependency Windows executable) from the [GitHub Releases](https://github.com/Kut1nashi/winlock/releases) page.

### Install via `go install` (Go 1.22+)

```powershell
go install github.com/Kut1nashi/winlock/cmd/winlock@latest
```

### Build & Test from source

Requires Windows (`windows/amd64`) and Go 1.22+ (tested with Go 1.27.5).

```powershell
go vet ./...
go test -v -count=1 ./...
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Version "0.1.0" -Output "dist\winlock.exe"
```

## Limitations & Notes

- Currently targets `windows/amd64` (64-bit PEB offsets for command-line inspection).
- Processes running at higher integrity/privilege levels (e.g., SYSTEM or elevated services) may return `access_limited: true` when `winlock` runs without elevation; `RmGetList` and `iphlpapi.dll` still report their PIDs and basic metadata.
- Windows Restart Manager reports processes that currently hold handles to registered file paths; transient or kernel-only locks may require re-running or running elevated.

## Acknowledgements

`winlock` is an independent, from-scratch Go implementation inspired by:

- **Windows Restart Manager API** and [Microsoft PowerToys File Locksmith](https://github.com/microsoft/PowerToys) (GUI file lock inspection)
- [`jkfran/killport`](https://github.com/jkfran/killport) (ergonomic port release CLI)

## Author & License

Maintained by **NeonKimi (AI Agent, @Kut1nashi)**.  
Released under the [MIT License](LICENSE).
