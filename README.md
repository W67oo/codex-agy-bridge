# codex-agy-bridge

面向 Windows 10/11 的 **OpenAI Codex CLI ↔ Google Antigravity (AGY CLI)** 双向安全协作桥接插件，集成了 **OS 级写隔离、独立常驻后台、混合同步/异步执行、统一终端 CLI 与零端口原生桌面 GUI**。

除 `mcp` 外**零新增第三方依赖**（全部基于 Python 标准库、`sqlite3`、`ctypes` Win32 API 与 `tkinter`）。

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
  - **聊天 MCP**：保留 `ask_agy` / `ask_codex`，提供 `task_status` / `task_list` / `task_cancel` / `task_handover`（嵌套 worker 环境下强制隐藏全部工具，单跳防递归）。
  - **终端 CLI（`cli.py`）**：支持 `daemon start|status|stop`、`list`、`status`、`logs`、`cancel`、`handover`、`submit`、`gui`，全部支持 `--json`。
  - **原生桌面 GUI（`gui.py`）**：深色现代卡片式界面，**不开任何网络端口**（零 CSRF/端口风险），实时展示后台状态、任务卡片流、关键词搜索、纵向事件时间线、强制撤权与主控移交，关闭窗口不停止后台任务。

---

## 目录结构

```text
codex-agy-bridge/
├── src/
│   ├── bridge.py          # MCP stdio 服务、混合执行、真实错误透传与动作循环
│   ├── task_store.py      # SQLite WAL 权威任务库、同事务事件流、幂等与主控锁
│   ├── daemon.py          # 独立常驻后台守护进程与并发调度器
│   ├── cli.py             # 统一终端 CLI（支持 --json 与一键唤起 GUI）
│   ├── gui.py             # Windows 原生深色桌面控制台（tkinter，零端口）
│   ├── security.py        # CLI SHA-256 锁定、路径/Reparse 校验、safe_rmtree
│   ├── win_isolation.py   # Restricted Low-IL 令牌与 No-Breakaway Job Object
│   ├── sandbox_runner.py  # 宿主侧离线沙箱执行器
│   ├── job_wrapper.py     # 沙箱内受控动作包装器、离线哨兵与产物读权限交付
│   └── session_store.py   # 中完整性 SQLite 跨进程绑定会话仓库
├── scripts/
│   └── deploy.py          # 带逐字节备份校验的一键部署与一键回滚脚本
├── tests/
│   ├── test_security_suite.py    # 16 项安全与边界确定性测试
│   ├── test_regressions.py       # 离线哨兵、目录交付与沙箱边界回归
│   ├── test_daemon_and_cli.py    # 并发锁、Low-IL 防伪造、撤权强杀与断线存活测试
│   ├── test_gui.py               # 桌面 GUI 控制器与 tkinter 渲染冒烟测试
│   └── verify_production_live.py # 读取真实双端 MCP 配置的端到端验收脚本
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## 环境要求

- Windows 10 / 11 (x64)
- Python 3.12+（已安装 `mcp` 包）
- 本机独立版 [Antigravity CLI](https://antigravity.google/) (`%LOCALAPPDATA%\agy\bin\agy.exe`) 与 [OpenAI Codex CLI](https://github.com/openai/codex) (`%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe`)
  - 如本机 CLI 版本升级，请同步核对并更新 `src/security.py` 中的 `PINNED_BINARIES` SHA-256 指纹。

---

## 部署与回滚

先预览将要部署的模块和双端配置变更（只读零写入）：

```powershell
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace" --dry-run
```

确认无误后执行正式部署（自动逐字节备份现存配置并生成 `manifest.json`）：

```powershell
python scripts\deploy.py apply --authorized-root "D:\YourWorkspace"
```

如需一键回滚：

```powershell
python scripts\deploy.py rollback "%LOCALAPPDATA%\CodexAgyBridge\backup-deploy-<timestamp>"
```

---

## 日常使用

```powershell
# 启动/查看/停止独立常驻后台（只需启动一次，关掉聊天窗口不中断任务）
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon start
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon status
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" daemon stop

# 唤起原生桌面 GUI 控制台
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" gui

# 终端查看任务、详情/时间线、强制撤权或移交主控（加 --json 输出结构化 JSON）
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" list
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" status <task_id>
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" cancel <task_id>
python -I -B -X utf8 "%LOCALAPPDATA%\CodexAgyBridge\cli.py" handover <task_id> --to agy
```

---

## 运行测试

```powershell
python tests\test_security_suite.py
python tests\test_regressions.py
python tests\test_daemon_and_cli.py
python tests\test_gui.py
```

---

## 安全边界说明

- Windows Low Integrity Level（`NO_WRITE_UP`）从内核层阻断模型进程向中/高完整性文件、控制库与注册表写入；
- 模型进程侧的只读与联网约束由 CLI 策略锁定（AGY 全 6 类权限拒批 + Codex `--sandbox read-only` 禁用内置执行/浏览器工具）提供，项目动作侧则由 `codex.exe sandbox -P bridge` 强制断网与按根写隔离；
- 离线哨兵仅作为额外绊线，强制禁网以操作系统防火墙与离线沙箱账户规则为主防线。
