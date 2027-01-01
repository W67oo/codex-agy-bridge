# codex-agy-bridge

面向 Windows 10/11 的 **OpenAI Codex CLI ↔ Google Antigravity (AGY CLI)** 双向安全协作桥接插件，集成了 **OS 级写隔离、独立常驻后台、混合同步/异步执行、统一终端 CLI、零端口原生桌面 GUI，以及按需白名单桌面会话桥接**。

除 `mcp`（`>=1.20.0`）外**零新增第三方依赖**（全部基于 Python 标准库、`sqlite3`、`ctypes` Win32 API 与 `tkinter`）。

---

## 核心特性

- **OS 内核级隔离与防越权**
  - **模型进程降权**：AGY 与 Codex 执行进程均运行在 Windows Restricted Low Integrity Level 令牌（`DISABLE_MAX_PRIVILEGE` + 禁用 `BUILTIN\Administrators` SID + `S-1-16-4096` Low IL）与无脱逃 Job Object（仅设 `KILL_ON_JOB_CLOSE`）内，内核 MIC 阻止其向任何中/高完整性路径、控制库 `tasks.sqlite`/`sessions.sqlite` 或注册表写入。
  - **项目动作离线沙箱**：所有项目内读写、列目录和命令执行统一经 `bridge_action` 协议转发至 Windows 按根独立 capability SID 离线沙箱（`codex.exe sandbox -P bridge` + 离线哨兵 + 嵌套子 Job 强杀后代树），绝不回退无沙箱。
  - **严格路径与二进制锁定**：独立版 `agy.exe` / `codex.exe` SHA-256 指纹校验；逐段检查 NTFS Reparse Point / Junction、拒绝 17 类恶意路径，并实时与宿主 MCP `roots` 取交集。
- **常驻后台与混合执行**
  - **独立常驻守护进程（`daemon.py`）**：Windows 命名互斥体单实例锁；默认最多 2 个互不重叠目录任务并行，重叠目录自动串行防踩踏；异常崩溃重启时将遗留运行中任务标为 `needs_check`，绝不静默重跑。
  - **智能混合模式**：短任务在 `wait_sec`（默认 60 秒）内直接返回答案与 `[session_id]` / `[task_id]`；长任务自动返回 `[task_pending]`，关闭聊天窗口后任务继续在独立常驻后台执行。
  - **权威状态与主控锁（`task_store.py`）**：全载荷 `request_hash` 幂等防重；按 `authorized_root` 严格隔离；乐观锁 `commander_version` 主控移交（仅当前主控可主动移交，本机用户可随时强制接管或停止撤权）。
- **三入口协同（MCP · CLI · 原生桌面 GUI）**
  - **聊天 MCP**：保留 `ask_agy` / `ask_codex`，提供 `task_status` / `task_list` / `task_cancel` / `task_handover`（嵌套 worker 环境下强制隐藏全部工具，单跳防递归）；可选提供 `desktop_sessions` / `ask_agy_gui` / `ask_codex_gui`。
  - **终端 CLI（`cli.py`）**：支持 `daemon start|status|stop`、`list`、`status`、`logs`、`cancel`、`handover`、`submit`、`gui`，全部支持 `--json`。
  - **原生桌面 GUI（`gui.py`）**：深色现代卡片式界面，**不开任何网络端口**（零 CSRF/端口风险），实时展示后台状态、任务卡片流、关键词搜索、纵向事件时间线、强制撤权与主控移交，关闭窗口不停止后台任务。

---

## 目录结构

```text
codex-agy-bridge/
├── src/
│   ├── bridge.py            # MCP stdio 服务、混合执行、真实错误透传与动作循环
│   ├── desktop_sessions.py  # 可选：白名单 AGY 桌面 RPC 与 Codex CLI resume 会话桥接
│   ├── task_store.py        # SQLite WAL 权威任务库、同事务事件流、幂等与主控锁
│   ├── daemon.py            # 独立常驻后台守护进程与并发调度器
│   ├── cli.py               # 统一终端 CLI（支持 --json 与一键唤起 GUI）
│   ├── gui.py               # Windows 原生深色桌面控制台（tkinter，零端口）
│   ├── security.py          # CLI SHA-256 锁定、路径/Reparse 校验、safe_rmtree
│   ├── win_isolation.py     # Restricted Low-IL 令牌与 No-Breakaway Job Object
│   ├── sandbox_runner.py    # 宿主侧离线沙箱执行器
│   ├── job_wrapper.py       # 沙箱内受控动作包装器、离线哨兵与产物读权限交付
│   └── session_store.py     # 中完整性 SQLite 跨进程绑定会话仓库
├── scripts/
│   ├── install.ps1          # Windows 一键安装脚本（环境体检、装依赖、部署与启动后台）
│   └── deploy.py            # 带逐字节备份校验的部署与一键回滚脚本（支持全新安装）
├── tests/
│   ├── test_security_suite.py    # 16 项安全与边界确定性测试
│   ├── test_regressions.py       # 离线哨兵、目录交付与沙箱边界回归
│   ├── test_daemon_and_cli.py    # 并发锁、Low-IL 防伪造、撤权强杀与断线存活测试
│   ├── test_desktop_sessions.py  # 白名单桌面会话桥接测试
│   ├── test_gui.py               # 桌面 GUI 控制器与 tkinter 渲染冒烟测试
│   └── verify_production_live.py # 读取真实双端 MCP 配置的端到端验收脚本
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## 环境要求

- Windows 10 / 11 (x64)
- Python 3.12+（需安装 `mcp>=1.20.0`，可用 `install.ps1 -InstallDeps` 自动安装）
- 本机独立版 CLI：
  - [Antigravity CLI](https://antigravity.google/)：`%LOCALAPPDATA%\agy\bin\agy.exe`
  - [OpenAI Codex CLI](https://github.com/openai/codex)：`%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe`
  - 默认会校验 `src/security.py` 中的 `PINNED_BINARIES` SHA-256 指纹；如本机 CLI 版本升级，请先自行核验可执行文件来源，再同步更新对应指纹。

---

## 一键安装（推荐）

### 方式 A：免克隆直接从 GitHub Release 安装（推荐）

下载 Release 中的 `install.ps1` 并执行（脚本会自动拉取对应版本的发布包、校验 `.sha256` 指纹后部署，并在结束时清理临时文件）：

```powershell
# 下载最新 Release 的安装脚本
Invoke-WebRequest -Uri "https://github.com/W67oo/codex-agy-bridge/releases/latest/download/install.ps1" -OutFile ".\install.ps1"

# 先预览（只读零写入）
.\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -DryRun

# 正式安装（自动安装 mcp、写入双端配置并启动常驻后台）
.\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -InstallDeps -StartDaemon

# 也可指定版本号
.\install.ps1 -Version "v0.2.0" -AuthorizedRoot "D:\YourWorkspace" -InstallDeps
```

### 方式 B：从本地仓库安装

在仓库根目录打开 PowerShell：

1. **先预览（只读零写入）**：

```powershell
.\scripts\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -DryRun
```

2. **正式安装（自动检查 Python、`mcp`、CLI 指纹，备份旧文件，部署并写入双端 MCP 配置）**：

```powershell
.\scripts\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -InstallDeps -StartDaemon
```

常用可选参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-AuthorizedRoot` | 必填（留空会交互询问） | 允许桥接器访问的工作区根目录，不能与安装/控制目录重叠 |
| `-Version` | `latest` | 独立运行（免克隆）时要下载的 GitHub Release 标签，如 `v0.2.0` |
| `-Repo` | `W67oo/codex-agy-bridge` | 独立运行时的 GitHub 仓库路径 |
| `-InstallDir` | `%LOCALAPPDATA%\CodexAgyBridge` | 桥接器模块安装目录 |
| `-ControlDir` | `%LOCALAPPDATA%\CodexAgyBridgeControl` | 控制库（SQLite）与会话状态目录 |
| `-Python` | 自动查找 `python` / `py -3` | 指定 Python 3.12+ 可执行文件路径 |
| `-HostTarget` | `all` | 选择要写入的宿主配置：`all`、`agy` 或 `codex` |
| `-InstallDeps` | 关闭 | 缺少 `mcp` 包时自动执行 `pip install "mcp>=1.20.0"` |
| `-SkipConfig` | 关闭 | 仅部署模块文件，不修改 AGY / Codex 配置文件 |
| `-StartDaemon` | 关闭 | 安装完成后立即启动独立常驻后台 |
| `-DryRun` | 关闭 | 只做环境体检和变更预览，不写入任何文件 |

> 如提示 PowerShell 执行策略禁止运行脚本，可临时执行：
> `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -DryRun`

安装完成后，**重启 AGY 和/或 Codex**，宿主即会加载新写入的 MCP 配置：
- AGY：`%USERPROFILE%\.gemini\config\mcp_config.json`（`mcpServers.codex_bridge`）
- Codex：`%USERPROFILE%\.codex\config.toml`（`[mcp_servers.agy_bridge]`）

---

## 手动部署与一键回滚

如果不想使用 PowerShell 脚本，可直接调用 `scripts\deploy.py`（支持全新安装，会自动创建缺失的目录和宿主配置文件，不会覆盖已有其他配置项）：

```powershell
# 预览（只读零写入）
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace" --dry-run

# 正式部署（已存在旧文件时会自动逐字节备份并生成 manifest.json）
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace"

# 只更新其中一端或跳过宿主配置
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace" --host agy
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace" --skip-config

# 自定义安装/控制目录与 Python
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace" --install-dir "D:\Bridge" --control-dir "D:\BridgeCtrl" --python "C:\Python312\python.exe"
```

如需一键回滚（仅当本次部署生成了 `backup-deploy-<timestamp>` 目录）：

```powershell
python scripts\deploy.py rollback "%LOCALAPPDATA%\CodexAgyBridge\backup-deploy-<timestamp>"
```

---

## 桌面会话桥接（可选）

除隔离的新建 worker 会话外，`src/desktop_sessions.py` 支持**显式白名单**桥接原生桌面会话：

- **MCP 工具**：`desktop_sessions`、`ask_agy_gui`、`ask_codex_gui`（按当前宿主目标暴露对应工具）。
- **白名单配置**：在 `%LOCALAPPDATA%\CodexAgyBridgeControl\desktop-sessions.json` 中显式登记允许访问的 UUID 会话及其绑定工作区目录（必须位于当前 `authorized_root` 与宿主 MCP `roots` 交集内）：

```json
{
  "agy": {
    "00000000-0000-0000-0000-000000000000": "D:\\YourWorkspace"
  },
  "codex": {
    "11111111-1111-1111-1111-111111111111": "D:\\YourWorkspace"
  }
}
```

- **安全约束**：
  - AGY 桌面端调用会通过 `netstat -ano` 与进程映像校验本机 RPC 对端身份，并锁定 `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe` 的 SHA-256（`AGY_SHA256`）。
  - Codex 会话通过独立版 `codex.exe exec --sandbox read-only ... resume` 续聊，且禁止在桌面端仍持有活跃写锁时并发写入。
  - 若投递结果未确认，控制目录会保留 `desktop-call.pending` 哨兵文件以阻止自动重试；请先人工核对目标会话状态，再删除该文件后继续。

---

## 日常使用

```powershell
# 启动/查看/停止独立常驻后台（只需启动一次，关掉聊天窗口不中断任务）
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon start
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon status
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon stop

# 唤起原生桌面 GUI 控制台
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" gui

# 终端查看任务、详情/时间线、日志、强制撤权或移交主控（加 --json 输出结构化 JSON）
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" list
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" status <task_id>
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" logs <task_id>
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" cancel <task_id>
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" handover <task_id> --to agy
```

---

## 运行测试

```powershell
python tests\test_security_suite.py
python tests\test_regressions.py
python tests\test_daemon_and_cli.py
python tests\test_desktop_sessions.py
python tests\test_gui.py
```

如需验证真实本机双端 MCP 配置的端到端链路：

```powershell
python tests\verify_production_live.py
```

---

## 常见问题与排错

- **`Standalone agy/codex CLI hash mismatch`**：本机 CLI 已升级，与 `src/security.py` 的 `PINNED_BINARIES` 不一致。核验二进制来源后更新对应 SHA-256 即可。
- **`Unverified AGY version`（桌面会话桥接）**：Antigravity 桌面端升级后 `language_server.exe` 指纹变化。核验后更新 `src/desktop_sessions.py` 中的 `AGY_SHA256`。
- **`Desktop call active or awaiting manual reconciliation`**：上次桌面投递中断或未确认，控制目录存在 `desktop-call.pending`。检查目标会话是否已收到消息后再手动删除该文件。
- **`Codex still owns this conversation`**：目标 Codex 桌面会话当前处于活跃写入状态，等待其空闲后重试即可。
- **安装后聊天里看不到工具**：确认已重启 AGY/Codex 宿主，且检查 `mcp_config.json` / `config.toml` 中 `command` 指向安装了 `mcp` 的 Python。

---

## 安全边界说明

- Windows Low Integrity Level（`NO_WRITE_UP`）从内核层阻断模型进程向中/高完整性文件、控制库与注册表写入；
- 模型进程侧的只读与联网约束由 CLI 策略锁定（AGY 全 6 类权限拒批 + Codex `--sandbox read-only` 禁用内置执行/浏览器工具）提供，项目动作侧则由 `codex.exe sandbox -P bridge` 强制断网与按根写隔离；
- 离线哨兵仅作为额外绊线，强制禁网以操作系统防火墙与离线沙箱账户规则为主防线。
