"""Modern dark card-based native Windows desktop GUI for codex-agy-bridge.

Zero third-party dependencies, zero network ports, direct local SQLite + daemon control.
Closing this window NEVER stops the resident background daemon or running tasks.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime
import json
import os
from pathlib import Path
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from daemon import ensure_daemon_running, is_daemon_healthy, is_pid_alive
from security import SecurityError, canonicalize_local_dir, is_within
from task_store import TERMINAL_STATES, TaskNotFoundError, TaskStore

DEFAULT_CONTROL_DIR = Path(os.environ.get('LOCALAPPDATA', '')) / 'CodexAgyBridgeControl'


def _detect_default_auth_root() -> str:
    env_val = os.environ.get('BRIDGE_AUTHORIZED_ROOT', '').strip()
    if env_val:
        return env_val
    mcp_cfg = Path.home() / '.gemini' / 'config' / 'mcp_config.json'
    if mcp_cfg.is_file():
        try:
            args = json.loads(mcp_cfg.read_text('utf-8')).get('mcpServers', {}).get('codex_bridge', {}).get('args', [])
            if '--authorized-root' in args:
                idx = args.index('--authorized-root')
                if idx + 1 < len(args) and str(args[idx + 1]).strip():
                    return str(args[idx + 1]).strip()
        except Exception:
            pass
    return ''

PALETTE = {
    'bg': '#0B0E14',
    'sidebar': '#10141D',
    'card': '#141923',
    'card_hover': '#1A2130',
    'card_sel': '#1B2740',
    'elevated': '#19202D',
    'input': '#0D1017',
    'border': '#1F2736',
    'border_hi': '#33415C',
    'text': '#EDF1F7',
    'text_sub': '#C2CCE0',
    'muted': '#7B879E',
    'accent': '#4F8CFF',
    'accent_bg': '#2563EB',
    'accent_hover': '#3B82F6',
    'danger_bg': '#2C1519',
    'danger_hover': '#3F1C22',
    'danger_fg': '#FF807A',
    'danger_bd': '#5C262C',
    'btn_bg': '#1A212E',
    'btn_hover': '#242D3E',
    'btn_dis_bg': '#131720',
    'btn_dis_fg': '#4C566A',
    'green': '#3EE08F',
    'red': '#FF7570',
}

STATUS_META = {
    'completed': ('已完成', '#122B22', '#3EE08F', '#2ECC71'),
    'running': ('执行中', '#142748', '#6DA8FF', '#4F8CFF'),
    'queued': ('排队中', '#2D2312', '#F5C16C', '#F0AD4E'),
    'cancelling': ('取消中', '#2D2312', '#F5C16C', '#F0AD4E'),
    'needs_check': ('待核查', '#302110', '#FFB961', '#F59E0B'),
    'failed': ('失败', '#2F1619', '#FF8A85', '#E5534B'),
    'cancelled': ('已取消', '#26181D', '#E0868A', '#C96066'),
}

TARGET_META = {
    'agy': ('AGY', '#162544', '#7EB3FF'),
    'codex': ('Codex', '#122A24', '#58E0B0'),
}

EVENT_LABELS = {
    'submitted': '任务已提交入队',
    'started': '后台已接单执行',
    'sandbox_action_start': '沙箱动作开始',
    'sandbox_action_done': '沙箱动作完成',
    'completed': '任务执行完成',
    'failed': '任务执行失败',
    'cancel_requested': '已发送撤权停止信号',
    'cancelled': '任务已强制终止',
    'handover': '主控权已事务移交',
    'needs_check': '标记为状态待核',
}

FONT_UI = ('Microsoft YaHei UI', 9)
FONT_UI_BOLD = ('Microsoft YaHei UI', 9, 'bold')
FONT_UI_SM = ('Microsoft YaHei UI', 8)
FONT_UI_SM_BOLD = ('Microsoft YaHei UI', 8, 'bold')
FONT_TITLE = ('Microsoft YaHei UI', 12, 'bold')
FONT_H2 = ('Microsoft YaHei UI', 10, 'bold')
FONT_MONO = ('Consolas', 9)
FONT_MONO_SM = ('Consolas', 8)
FONT_CODE = ('Consolas', 10)


def fmt_ts(ts: float | None) -> str:
    if not ts:
        return '-'
    return datetime.datetime.fromtimestamp(float(ts)).strftime('%Y-%m-%d %H:%M:%S')


def fmt_short_time(ts: float | None) -> str:
    if not ts:
        return '-'
    return datetime.datetime.fromtimestamp(float(ts)).strftime('%H:%M:%S')


def _enable_windows_chrome(root: tk.Misc) -> None:
    if sys.platform != 'win32':
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        val = ctypes.c_int(1)
        for attr in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(val), ctypes.sizeof(val)
            )
    except Exception:
        pass


def _round_rect(canvas: tk.Canvas, x1: float, y1: float, x2: float, y2: float, r: float, **kw) -> int:
    r = max(0.0, min(r, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    pts = [
        x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
        x1, y2, x1, y2 - r, x1, y1 + r, x1, y1,
    ]
    return canvas.create_polygon(pts, smooth=True, splinesteps=24, **kw)


class RoundedButton(tk.Canvas):
    """Smooth rounded-corner flat button with hover and disabled states."""

    def __init__(
        self,
        parent,
        text: str,
        command=None,
        *,
        variant: str = 'ghost',
        width: int = 92,
        height: int = 32,
        radius: int = 8,
        font=FONT_UI_BOLD,
        bg_outer: str | None = None,
    ) -> None:
        outer = bg_outer or parent.cget('bg')
        super().__init__(parent, width=width, height=height, bg=outer, highlightthickness=0, bd=0)
        self._text = text
        self._command = command
        self._variant = variant
        self._bw = width
        self._bh = height
        self._r = radius
        self._font = font
        self._hover = False
        self._enabled = True

        self._draw()
        self.bind('<Enter>', self._on_enter)
        self.bind('<Leave>', self._on_leave)
        self.bind('<ButtonRelease-1>', self._on_click)

    def _colors(self) -> tuple[str, str, str]:
        if not self._enabled:
            return PALETTE['btn_dis_bg'], PALETTE['border'], PALETTE['btn_dis_fg']
        if self._variant == 'primary':
            bg = PALETTE['accent_hover'] if self._hover else PALETTE['accent_bg']
            return bg, bg, '#FFFFFF'
        if self._variant == 'danger':
            bg = PALETTE['danger_hover'] if self._hover else PALETTE['danger_bg']
            return bg, PALETTE['danger_bd'], PALETTE['danger_fg']
        bg = PALETTE['btn_hover'] if self._hover else PALETTE['btn_bg']
        bd = PALETTE['border_hi'] if self._hover else PALETTE['border']
        return bg, bd, PALETTE['text']

    def _draw(self) -> None:
        self.delete('all')
        bg, bd, fg = self._colors()
        _round_rect(self, 1, 1, self._bw - 1, self._bh - 1, self._r, fill=bg, outline=bd, width=1)
        self.create_text(self._bw / 2, self._bh / 2, text=self._text, fill=fg, font=self._font)
        self.configure(cursor='hand2' if self._enabled else 'arrow')

    def set_enabled(self, enabled: bool) -> None:
        if self._enabled != enabled:
            self._enabled = enabled
            if not enabled:
                self._hover = False
            self._draw()

    def set_text(self, text: str) -> None:
        self._text = text
        self._draw()

    def _on_enter(self, _e) -> None:
        if self._enabled:
            self._hover = True
            self._draw()

    def _on_leave(self, _e) -> None:
        if self._hover:
            self._hover = False
            self._draw()

    def _on_click(self, e) -> None:
        if self._enabled and self._command and 0 <= e.x <= self._bw and 0 <= e.y <= self._bh:
            self._command()


class PillBadge(tk.Canvas):
    """Compact rounded status/target pill."""

    def __init__(
        self,
        parent,
        text: str,
        *,
        bg_fill: str,
        fg: str,
        dot: str | None = None,
        bg_outer: str | None = None,
        height: int = 22,
        pad_x: int = 9,
        font=FONT_UI_SM_BOLD,
    ) -> None:
        outer = bg_outer or parent.cget('bg')
        super().__init__(parent, height=height, width=10, bg=outer, highlightthickness=0, bd=0)
        self._pill_h = height
        self._pill_pad = pad_x
        self._pill_font = font
        self.update_badge(text, bg_fill=bg_fill, fg=fg, dot=dot, bg_outer=outer)

    def update_badge(
        self,
        text: str,
        *,
        bg_fill: str,
        fg: str,
        dot: str | None = None,
        bg_outer: str | None = None,
    ) -> None:
        if bg_outer:
            self.configure(bg=bg_outer)
        self.delete('all')
        # Measure text width cleanly
        tmp = self.create_text(0, 0, text=text, font=self._pill_font, anchor='w')
        bbox = self.bbox(tmp)
        self.delete(tmp)
        tw = (bbox[2] - bbox[0]) if bbox else len(text) * 8
        dot_space = 13 if dot else 0
        w = int(tw + self._pill_pad * 2 + dot_space + 2)
        self.configure(width=w)
        _round_rect(self, 1, 1, w - 1, self._pill_h - 1, self._pill_h / 2, fill=bg_fill, outline='')
        tx = self._pill_pad
        if dot:
            cy = self._pill_h / 2
            self.create_oval(tx, cy - 3.5, tx + 7, cy + 3.5, fill=dot, outline='')
            tx += 12
        self.create_text(tx, self._pill_h / 2, text=text, fill=fg, font=self._pill_font, anchor='w')


class SegmentedBar(tk.Frame):
    """Modern pill-style segmented tab/filter control."""

    def __init__(self, parent, options: list[tuple[str, str]], initial: str, on_change, *, bg_outer: str | None = None) -> None:
        outer = bg_outer or parent.cget('bg')
        super().__init__(parent, bg=PALETTE['input'], padx=3, pady=3, highlightthickness=1, highlightbackground=PALETTE['border'])
        self._seg_items = options
        self._seg_val = initial
        self._seg_cb = on_change
        self._seg_labels: dict[str, tk.Label] = {}
        for key, title in options:
            lbl = tk.Label(
                self,
                text=title,
                font=FONT_UI_SM_BOLD,
                padx=11,
                pady=4,
                cursor='hand2',
                bd=0,
            )
            lbl.pack(side='left', padx=1)
            lbl.bind('<Button-1>', lambda _e, k=key: self.select(k))
            lbl.bind('<Enter>', lambda _e, k=key: self._paint(hover=k))
            lbl.bind('<Leave>', lambda _e: self._paint())
            self._seg_labels[key] = lbl
        self._paint()

    @property
    def value(self) -> str:
        return self._seg_val

    def select(self, key: str, *, silent: bool = False) -> None:
        if key == self._seg_val:
            return
        self._seg_val = key
        self._paint()
        if not silent and self._seg_cb:
            self._seg_cb(key)

    def _paint(self, hover: str | None = None) -> None:
        for key, lbl in self._seg_labels.items():
            if key == self._seg_val:
                lbl.configure(bg=PALETTE['accent_bg'], fg='#FFFFFF')
            elif key == hover:
                lbl.configure(bg=PALETTE['elevated'], fg=PALETTE['text'])
            else:
                lbl.configure(bg=PALETTE['input'], fg=PALETTE['muted'])


class BridgeGuiController:
    """Testable UI-agnostic controller bridging GUI actions to TaskStore and Daemon."""

    def __init__(self, *, control_dir: Path, authorized_root: Path) -> None:
        self.control_dir = control_dir
        self.authorized_root = authorized_root
        self.store = TaskStore(control_dir / 'tasks.sqlite')

    def fetch_snapshot(self, *, status_filter: str = '', limit: int = 80) -> dict:
        healthy = is_daemon_healthy(self.store)
        raw_dmn = self.store.get_daemon_state()
        all_tasks = self.store.list_tasks(status='', limit=limit)
        if status_filter == 'active':
            tasks = [t for t in all_tasks if t['status'] in ('running', 'queued', 'cancelling')]
        elif status_filter == 'issue':
            tasks = [t for t in all_tasks if t['status'] in ('failed', 'cancelled', 'needs_check')]
        elif status_filter:
            tasks = [t for t in all_tasks if t['status'] == status_filter]
        else:
            tasks = all_tasks
        counts = {
            'total': len(all_tasks),
            'active': sum(1 for t in all_tasks if t['status'] in ('running', 'queued', 'cancelling')),
            'completed': sum(1 for t in all_tasks if t['status'] == 'completed'),
            'issue': sum(1 for t in all_tasks if t['status'] in ('failed', 'cancelled', 'needs_check')),
        }
        return {
            'daemon_running': healthy is not None,
            'daemon': healthy or raw_dmn,
            'tasks': tasks,
            'counts': counts,
        }

    def fetch_detail(self, task_id: str) -> dict:
        return {
            'task': self.store.get_task(task_id),
            'events': self.store.get_events(task_id, limit=300),
        }

    def start_daemon(self) -> dict:
        return ensure_daemon_running(self.control_dir)

    def stop_daemon(self) -> bool:
        raw = self.store.get_daemon_state()
        if not raw or not is_pid_alive(int(raw.get('pid') or 0)):
            return True
        self.store.request_daemon_stop()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not is_pid_alive(int(raw['pid'])):
                return True
            time.sleep(0.15)
        return not is_pid_alive(int(raw['pid']))

    def submit_task(self, *, target: str, cwd_raw: str, prompt: str) -> dict:
        p_clean = prompt.strip()
        if not p_clean or len(p_clean) > 48000:
            raise ValueError('任务说明不能为空，且不超过 48000 字符。')
        install_dir = Path(__file__).resolve().parent
        cwd = canonicalize_local_dir(
            cwd_raw.strip() or str(self.authorized_root),
            forbidden_overlap=[install_dir, self.control_dir],
        )
        if not is_within(cwd, self.authorized_root):
            raise SecurityError(f'工作目录超出授权上限：{self.authorized_root}')
        task, _ = self.store.submit_task(
            target=target,
            commander='user',
            authorized_root=self.authorized_root,
            effective_cwd=cwd,
            prompt=p_clean,
        )
        ensure_daemon_running(self.control_dir)
        return task

    def force_cancel(self, task_id: str) -> dict:
        return self.store.request_cancel(task_id, actor='user', force=True)

    def force_handover(self, task_id: str, new_commander: str) -> dict:
        return self.store.handover(task_id, actor='user', new_commander=new_commander, force=True)


class BridgeConsoleApp:
    def __init__(self, root: tk.Tk, ctrl: BridgeGuiController) -> None:
        self.root = root
        self.ctrl = ctrl
        self.selected_tid: str | None = None
        self.search_var = tk.StringVar(value='')
        self.auto_refresh = True
        self._busy = False
        self._refresh_job: str | None = None
        self._last_tasks: list[dict] = []
        self._last_detail: dict | None = None
        self._handover_target = 'agy'
        self._detail_tab = 'result'

        self.root.title('Codex · AGY 协作台')
        self.root.geometry('1240x780')
        self.root.minsize(960, 600)
        self.root.configure(bg=PALETTE['bg'])

        self._build_ui()
        _enable_windows_chrome(self.root)
        self.refresh_now()
        self._schedule_refresh()

    def _build_logo(self, parent) -> tk.Canvas:
        c = tk.Canvas(parent, width=30, height=30, bg=PALETTE['sidebar'], highlightthickness=0)
        _round_rect(c, 1, 1, 29, 29, 8, fill='#17223B', outline='#2B3E68', width=1)
        c.create_line(10, 15, 20, 15, fill='#6384B8', width=2)
        c.create_oval(6, 11, 14, 19, fill='#4F8CFF', outline='')
        c.create_oval(16, 11, 24, 19, fill='#3EE08F', outline='')
        return c

    def _build_ui(self) -> None:
        # 1. Top Header Bar
        header = tk.Frame(self.root, bg=PALETTE['sidebar'], padx=18, pady=12)
        header.pack(fill='x', side='top')

        h_left = tk.Frame(header, bg=PALETTE['sidebar'])
        h_left.pack(side='left')
        self._build_logo(h_left).pack(side='left', padx=(0, 10))
        title_box = tk.Frame(h_left, bg=PALETTE['sidebar'])
        title_box.pack(side='left')
        tk.Label(title_box, text='Codex · AGY 协作台', font=FONT_TITLE, bg=PALETTE['sidebar'], fg=PALETTE['text']).pack(anchor='w')
        tk.Label(title_box, text='本地隔离沙箱 · 独立常驻后台 · 零端口控制面', font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted']).pack(anchor='w')

        self.daemon_pill = PillBadge(
            h_left, '检测后台...', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'],
            dot=PALETTE['muted'], bg_outer=PALETTE['sidebar'], height=26, pad_x=11,
        )
        self.daemon_pill.pack(side='left', padx=(18, 0))

        # Right metrics + action buttons
        h_right = tk.Frame(header, bg=PALETTE['sidebar'])
        h_right.pack(side='right')

        self.metric_pills: dict[str, PillBadge] = {}
        for key, label, bgf, fg in (
            ('active', '进行中 0', '#142748', '#6DA8FF'),
            ('completed', '完成 0', '#122B22', '#3EE08F'),
            ('issue', '异常 0', '#2F1619', '#FF8A85'),
        ):
            p = PillBadge(h_right, label, bg_fill=bgf, fg=fg, bg_outer=PALETTE['sidebar'], height=24, pad_x=9)
            p.pack(side='left', padx=(0, 6))
            self.metric_pills[key] = p

        tk.Frame(h_right, width=1, height=22, bg=PALETTE['border']).pack(side='left', padx=10)

        self.btn_daemon_toggle = RoundedButton(
            h_right, '停止后台', command=self._on_toggle_daemon, variant='ghost', width=86, height=32, bg_outer=PALETTE['sidebar']
        )
        self.btn_daemon_toggle.pack(side='left', padx=(0, 8))

        RoundedButton(
            h_right, '刷新', command=self.refresh_now, variant='ghost', width=62, height=32, bg_outer=PALETTE['sidebar']
        ).pack(side='left', padx=(0, 8))

        RoundedButton(
            h_right, '+ 新建任务', command=self._open_new_task_dialog, variant='primary', width=102, height=32, bg_outer=PALETTE['sidebar']
        ).pack(side='left')

        tk.Frame(self.root, height=1, bg=PALETTE['border']).pack(fill='x')

        # 2. Main Body (Left Task Stream | Right Detail Workspace)
        body = tk.Frame(self.root, bg=PALETTE['bg'])
        body.pack(fill='both', expand=True)

        # Left Column
        left_col = tk.Frame(body, bg=PALETTE['sidebar'], width=395)
        left_col.pack(side='left', fill='y')
        left_col.pack_propagate(False)

        left_ctrl = tk.Frame(left_col, bg=PALETTE['sidebar'], padx=14, pady=12)
        left_ctrl.pack(fill='x')

        # Search bar
        search_wrap = tk.Frame(
            left_ctrl, bg=PALETTE['input'], padx=10, pady=6,
            highlightthickness=1, highlightbackground=PALETTE['border'],
        )
        search_wrap.pack(fill='x', pady=(0, 10))
        tk.Label(search_wrap, text='⌕', font=('Segoe UI Symbol', 10), bg=PALETTE['input'], fg=PALETTE['muted']).pack(side='left', padx=(0, 6))
        ent_search = tk.Entry(
            search_wrap, textvariable=self.search_var, bg=PALETTE['input'], fg=PALETTE['text'],
            insertbackground=PALETTE['text'], relief='flat', bd=0, font=FONT_UI,
        )
        ent_search.pack(side='left', fill='x', expand=True)
        self.search_var.trace_add('write', lambda *_: self._render_task_cards())

        self.filter_bar = SegmentedBar(
            left_ctrl,
            [('', '全部'), ('active', '进行中'), ('completed', '已完成'), ('issue', '异常')],
            initial='',
            on_change=lambda _k: self.refresh_now(),
            bg_outer=PALETTE['sidebar'],
        )
        self.filter_bar.pack(fill='x')

        tk.Frame(left_col, height=1, bg=PALETTE['border']).pack(fill='x')

        # Scrollable Task Card List
        list_wrap = tk.Frame(left_col, bg=PALETTE['sidebar'])
        list_wrap.pack(fill='both', expand=True)

        self.list_canvas = tk.Canvas(list_wrap, bg=PALETTE['sidebar'], highlightthickness=0, bd=0)
        self.list_scroll = tk.Scrollbar(list_wrap, orient='vertical', command=self.list_canvas.yview, width=8)
        self.cards_host = tk.Frame(self.list_canvas, bg=PALETTE['sidebar'], padx=12, pady=10)
        self._cards_win = self.list_canvas.create_window((0, 0), window=self.cards_host, anchor='nw')

        self.list_canvas.configure(yscrollcommand=self.list_scroll.set)
        self.list_canvas.pack(side='left', fill='both', expand=True)
        self.list_scroll.pack(side='right', fill='y')

        self.cards_host.bind('<Configure>', lambda _e: self.list_canvas.configure(scrollregion=self.list_canvas.bbox('all')))
        self.list_canvas.bind('<Configure>', lambda e: self.list_canvas.itemconfigure(self._cards_win, width=e.width))
        self.list_canvas.bind_all('<MouseWheel>', self._on_mousewheel)

        # Vertical Divider
        tk.Frame(body, width=1, bg=PALETTE['border']).pack(side='left', fill='y')

        # Right Column: Detail Workspace
        right_col = tk.Frame(body, bg=PALETTE['bg'], padx=22, pady=18)
        right_col.pack(side='left', fill='both', expand=True)

        # Detail Header Card
        self.detail_header = tk.Frame(
            right_col, bg=PALETTE['card'], padx=18, pady=16,
            highlightthickness=1, highlightbackground=PALETTE['border'],
        )
        self.detail_header.pack(fill='x', pady=(0, 14))

        top_row = tk.Frame(self.detail_header, bg=PALETTE['card'])
        top_row.pack(fill='x')

        id_wrap = tk.Frame(top_row, bg=PALETTE['card'])
        id_wrap.pack(side='left')
        self.lbl_tid = tk.Label(id_wrap, text='选择左侧任务查看详情', font=('Consolas', 13, 'bold'), bg=PALETTE['card'], fg=PALETTE['text'])
        self.lbl_tid.pack(side='left')
        self.detail_status_pill = PillBadge(
            id_wrap, '-', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'], bg_outer=PALETTE['card'], height=24, pad_x=10
        )
        self.detail_status_pill.pack(side='left', padx=(12, 6))
        self.detail_target_pill = PillBadge(
            id_wrap, '-', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'], bg_outer=PALETTE['card'], height=24, pad_x=9
        )
        self.detail_target_pill.pack(side='left')

        act_wrap = tk.Frame(top_row, bg=PALETTE['card'])
        act_wrap.pack(side='right')
        self.btn_copy_tid = RoundedButton(act_wrap, '复制 ID', command=lambda: self._copy_field('task_id'), width=72, height=30, bg_outer=PALETTE['card'])
        self.btn_copy_tid.pack(side='left', padx=(0, 6))
        self.btn_copy_sid = RoundedButton(act_wrap, '复制会话', command=lambda: self._copy_field('session_id'), width=78, height=30, bg_outer=PALETTE['card'])
        self.btn_copy_sid.pack(side='left', padx=(0, 8))
        self.btn_cancel = RoundedButton(act_wrap, '强制停止', command=self._on_cancel_task, variant='danger', width=86, height=30, bg_outer=PALETTE['card'])
        self.btn_cancel.pack(side='left')

        # Metadata Grid
        meta_grid = tk.Frame(self.detail_header, bg=PALETTE['card'])
        meta_grid.pack(fill='x', pady=(14, 12))
        meta_grid.columnconfigure(1, weight=1)
        meta_grid.columnconfigure(3, weight=1)

        self.meta_labels: dict[str, tk.Label] = {}
        meta_specs = [
            ('commander', '当前主控', 0, 0), ('times', '创建 / 更新', 0, 2),
            ('session_id', '会话 ID', 1, 0), ('authorized_root', '授权上限', 1, 2),
            ('effective_cwd', '工作目录', 2, 0),
        ]
        for key, label, r, c in meta_specs:
            tk.Label(meta_grid, text=label, font=FONT_UI_SM, bg=PALETTE['card'], fg=PALETTE['muted']).grid(
                row=r, column=c, sticky='w', padx=(0, 10), pady=4
            )
            lbl = tk.Label(meta_grid, text='-', font=FONT_MONO, bg=PALETTE['card'], fg=PALETTE['text_sub'], anchor='w')
            lbl.grid(row=r, column=c + 1, columnspan=(3 if key == 'effective_cwd' else 1), sticky='ew', padx=(0, 18), pady=4)
            self.meta_labels[key] = lbl

        # Handover bar
        tk.Frame(self.detail_header, height=1, bg=PALETTE['border']).pack(fill='x', pady=(2, 10))
        ho_row = tk.Frame(self.detail_header, bg=PALETTE['card'])
        ho_row.pack(fill='x')
        tk.Label(ho_row, text='主控移交目标', font=FONT_UI_SM, bg=PALETTE['card'], fg=PALETTE['muted']).pack(side='left', padx=(0, 10))
        self.ho_seg = SegmentedBar(
            ho_row,
            [('agy', 'AGY'), ('codex', 'Codex'), ('user', '本机用户')],
            initial='agy',
            on_change=lambda k: setattr(self, '_handover_target', k),
            bg_outer=PALETTE['card'],
        )
        self.ho_seg.pack(side='left', padx=(0, 10))
        self.btn_handover = RoundedButton(
            ho_row, '确认移交主控', command=self._on_handover, variant='ghost', width=106, height=30, bg_outer=PALETTE['card']
        )
        self.btn_handover.pack(side='left')

        # Detail Content Card with Segmented Tabs
        content_card = tk.Frame(
            right_col, bg=PALETTE['card'], padx=18, pady=14,
            highlightthickness=1, highlightbackground=PALETTE['border'],
        )
        content_card.pack(fill='both', expand=True)

        tab_bar = tk.Frame(content_card, bg=PALETTE['card'])
        tab_bar.pack(fill='x', pady=(0, 12))
        self.tab_seg = SegmentedBar(
            tab_bar,
            [('result', '执行结果 / 摘要'), ('prompt', '任务指令'), ('timeline', '事件时间线')],
            initial='result',
            on_change=self._on_tab_change,
            bg_outer=PALETTE['card'],
        )
        self.tab_seg.pack(side='left')
        self.lbl_ev_badge = tk.Label(tab_bar, text='', font=FONT_MONO_SM, bg=PALETTE['card'], fg=PALETTE['muted'])
        self.lbl_ev_badge.pack(side='right')

        # Stack container
        self.tab_stack = tk.Frame(content_card, bg=PALETTE['card'])
        self.tab_stack.pack(fill='both', expand=True)

        self.view_result = self._make_code_view(self.tab_stack)
        self.view_prompt = self._make_code_view(self.tab_stack)
        self.view_timeline = self._make_timeline_view(self.tab_stack)
        self._show_active_tab()

        # 3. Bottom Status Bar
        tk.Frame(self.root, height=1, bg=PALETTE['border']).pack(fill='x')
        foot = tk.Frame(self.root, bg=PALETTE['sidebar'], padx=18, pady=7)
        foot.pack(fill='x', side='bottom')
        self.lbl_notice = tk.Label(
            foot,
            text=f'本地直连控制库 · 授权上限：{self.ctrl.authorized_root} · 关闭本窗口不会停止后台任务',
            font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted'],
        )
        self.lbl_notice.pack(side='left')
        self.lbl_sync = tk.Label(foot, text='', font=FONT_MONO_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted'])
        self.lbl_sync.pack(side='right')

    def _make_code_view(self, parent) -> tuple[tk.Frame, tk.Text]:
        wrap = tk.Frame(parent, bg=PALETTE['input'], highlightthickness=1, highlightbackground=PALETTE['border'])
        txt = tk.Text(
            wrap, wrap='word', bg=PALETTE['input'], fg=PALETTE['text'],
            insertbackground=PALETTE['text'], selectbackground=PALETTE['card_sel'],
            relief='flat', bd=0, font=FONT_CODE, padx=14, pady=12, spacing1=2, spacing3=2,
        )
        sb = tk.Scrollbar(wrap, orient='vertical', command=txt.yview, width=8)
        txt.configure(yscrollcommand=sb.set, state='disabled')
        txt.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        return wrap, txt

    def _make_timeline_view(self, parent) -> tuple[tk.Frame, tk.Canvas, tk.Frame, int]:
        wrap = tk.Frame(parent, bg=PALETTE['input'], highlightthickness=1, highlightbackground=PALETTE['border'])
        cv = tk.Canvas(wrap, bg=PALETTE['input'], highlightthickness=0, bd=0)
        sb = tk.Scrollbar(wrap, orient='vertical', command=cv.yview, width=8)
        inner = tk.Frame(cv, bg=PALETTE['input'], padx=16, pady=14)
        win_id = cv.create_window((0, 0), window=inner, anchor='nw')
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        inner.bind('<Configure>', lambda _e: cv.configure(scrollregion=cv.bbox('all')))
        cv.bind('<Configure>', lambda e: cv.itemconfigure(win_id, width=e.width))
        return wrap, cv, inner, win_id

    def _on_mousewheel(self, event) -> None:
        widget = self.root.winfo_containing(event.x_root, event.y_root)
        if widget is None:
            return
        # Scroll left card stream if pointer is over left sidebar
        cur = widget
        while cur is not None:
            if cur is self.list_canvas:
                self.list_canvas.yview_scroll(int(-1 * (event.delta / 120)), 'units')
                return
            if cur is self.view_timeline[1]:
                self.view_timeline[1].yview_scroll(int(-1 * (event.delta / 120)), 'units')
                return
            cur = cur.master

    def _on_tab_change(self, key: str) -> None:
        self._detail_tab = key
        self._show_active_tab()

    def _show_active_tab(self) -> None:
        for w in (self.view_result[0], self.view_prompt[0], self.view_timeline[0]):
            w.pack_forget()
        if self._detail_tab == 'result':
            self.view_result[0].pack(fill='both', expand=True)
        elif self._detail_tab == 'prompt':
            self.view_prompt[0].pack(fill='both', expand=True)
        else:
            self.view_timeline[0].pack(fill='both', expand=True)

    def _set_text(self, txt: tk.Text, value: str, *, fg: str | None = None) -> None:
        txt.configure(state='normal', fg=fg or PALETTE['text'])
        txt.delete('1.0', 'end')
        txt.insert('1.0', value)
        txt.configure(state='disabled')

    def _set_notice(self, msg: str) -> None:
        self.lbl_notice.configure(text=msg)

    def _copy_field(self, field: str) -> None:
        if not self._last_detail:
            return
        t = self._last_detail['task']
        val = t['task_id'] if field == 'task_id' else (t['result_session_id'] or t['session_id'] or '')
        if not val:
            self._set_notice('当前任务尚无会话 ID')
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(val)
        self._set_notice(f'已复制到剪贴板：{val}')

    def _run_bg(self, fn, on_ok, label: str) -> None:
        if self._busy:
            return
        self._busy = True
        self._set_notice(f'正在执行：{label}...')

        def worker():
            try:
                res = fn()
            except Exception as exc:
                self.root.after(0, lambda e=exc: self._finish_bg_err(label, e))
                return
            self.root.after(0, lambda r=res: self._finish_bg_ok(on_ok, r))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_bg_ok(self, cb, res) -> None:
        self._busy = False
        try:
            cb(res)
        finally:
            self.refresh_now()

    def _finish_bg_err(self, label: str, exc: Exception) -> None:
        self._busy = False
        self._set_notice(f'{label}失败：{exc}')
        messagebox.showerror(f'{label}失败', str(exc), parent=self.root)

    def refresh_now(self) -> None:
        try:
            snap = self.ctrl.fetch_snapshot(status_filter=self.filter_bar.value)
            self._daemon_running = snap['daemon_running']
            if snap['daemon_running'] and snap['daemon']:
                d = snap['daemon']
                det = '独立常驻' if d.get('detached_from_job', 1) else '宿主内'
                self.daemon_pill.update_badge(
                    f"后台在线 · PID {d['pid']} · {det}",
                    bg_fill='#122B22', fg='#3EE08F', dot='#2ECC71',
                )
                self.btn_daemon_toggle.set_text('停止后台')
            else:
                self.daemon_pill.update_badge(
                    '后台已停止', bg_fill='#2F1619', fg='#FF8A85', dot='#E5534B',
                )
                self.btn_daemon_toggle.set_text('启动后台')

            c = snap['counts']
            self.metric_pills['active'].update_badge(f"进行中 {c['active']}", bg_fill='#142748', fg='#6DA8FF')
            self.metric_pills['completed'].update_badge(f"完成 {c['completed']}", bg_fill='#122B22', fg='#3EE08F')
            self.metric_pills['issue'].update_badge(f"异常 {c['issue']}", bg_fill='#2F1619', fg='#FF8A85')

            self._last_tasks = snap['tasks']
            self._render_task_cards()
            self.lbl_sync.configure(text=f'同步于 {fmt_short_time(time.time())}')
        except Exception as exc:
            self.lbl_sync.configure(text=f'同步异常：{exc}')

    def _filtered_tasks(self) -> list[dict]:
        q = self.search_var.get().strip().lower()
        if not q:
            return self._last_tasks
        out = []
        for t in self._last_tasks:
            blob = f"{t['task_id']} {t['target']} {t['status']} {t['commander']} {t['effective_cwd']} {t['prompt']} {t['result_text']} {t['error_summary']}".lower()
            if q in blob:
                out.append(t)
        return out

    def _render_task_cards(self) -> None:
        tasks = self._filtered_tasks()
        for child in self.cards_host.winfo_children():
            child.destroy()

        if not tasks:
            tk.Label(
                self.cards_host, text='暂无匹配的任务记录', font=FONT_UI,
                bg=PALETTE['sidebar'], fg=PALETTE['muted'], pady=48,
            ).pack(fill='x')
            self.selected_tid = None
            self._clear_detail()
            return

        ids = {t['task_id'] for t in tasks}
        if not self.selected_tid or self.selected_tid not in ids:
            self.selected_tid = tasks[0]['task_id']

        for t in tasks:
            self._create_task_card(t, selected=(t['task_id'] == self.selected_tid))

        if self.selected_tid:
            self._load_detail(self.selected_tid)

    def _create_task_card(self, t: dict, *, selected: bool) -> None:
        tid = t['task_id']
        st_label, st_bg, st_fg, st_dot = STATUS_META.get(t['status'], (t['status'], '#1E2430', '#C2CCE0', '#7B879E'))
        tg_label, tg_bg, tg_fg = TARGET_META.get(t['target'], (t['target'].upper(), '#1E2430', '#C2CCE0'))

        bg = PALETTE['card_sel'] if selected else PALETTE['card']
        bd = PALETTE['accent'] if selected else PALETTE['border']

        card = tk.Frame(
            self.cards_host, bg=bg, cursor='hand2',
            highlightthickness=1, highlightbackground=bd,
        )
        card.pack(fill='x', pady=(0, 8))

        # Left 3px accent strip
        strip = tk.Frame(card, bg=st_dot, width=3)
        strip.pack(side='left', fill='y')

        inner = tk.Frame(card, bg=bg, padx=11, pady=9)
        inner.pack(side='left', fill='both', expand=True)

        # Row 1: target pill + task_id + status pill
        r1 = tk.Frame(inner, bg=bg)
        r1.pack(fill='x')
        p_tg = PillBadge(r1, tg_label, bg_fill=tg_bg, fg=tg_fg, bg_outer=bg, height=20, pad_x=7)
        p_tg.pack(side='left', padx=(0, 7))
        l_tid = tk.Label(r1, text=tid, font=FONT_MONO, bg=bg, fg=PALETTE['text'])
        l_tid.pack(side='left')
        p_st = PillBadge(r1, st_label, bg_fill=st_bg, fg=st_fg, dot=st_dot, bg_outer=bg, height=20, pad_x=7)
        p_st.pack(side='right')

        # Row 2: summary preview
        raw_prev = (t['error_summary'] or t['result_text'] or t['prompt']).replace('\n', ' ').strip()
        if len(raw_prev) > 46:
            raw_prev = raw_prev[:45] + '…'
        l_prev = tk.Label(inner, text=raw_prev or '(空)', font=FONT_UI, bg=bg, fg=PALETTE['text_sub'], anchor='w')
        l_prev.pack(fill='x', pady=(6, 4))

        # Row 3: commander + timestamp
        r3 = tk.Frame(inner, bg=bg)
        r3.pack(fill='x')
        l_cmd = tk.Label(r3, text=f"主控 {t['commander']} · v{t['commander_version']}", font=FONT_UI_SM, bg=bg, fg=PALETTE['muted'])
        l_cmd.pack(side='left')
        l_tm = tk.Label(r3, text=fmt_short_time(t['updated_at']), font=FONT_MONO_SM, bg=bg, fg=PALETTE['muted'])
        l_tm.pack(side='right')

        widgets = (card, inner, r1, l_tid, l_prev, r3, l_cmd, l_tm, p_tg, p_st)

        def on_click(_e, task_id=tid):
            if self.selected_tid != task_id:
                self.selected_tid = task_id
                self._render_task_cards()

        def on_enter(_e):
            if not selected:
                for w in (card, inner, r1, l_tid, l_prev, r3, l_cmd, l_tm):
                    w.configure(bg=PALETTE['card_hover'])
                p_tg.configure(bg=PALETTE['card_hover'])
                p_st.configure(bg=PALETTE['card_hover'])

        def on_leave(_e):
            if not selected:
                for w in (card, inner, r1, l_tid, l_prev, r3, l_cmd, l_tm):
                    w.configure(bg=PALETTE['card'])
                p_tg.configure(bg=PALETTE['card'])
                p_st.configure(bg=PALETTE['card'])

        for w in widgets:
            w.bind('<Button-1>', on_click)
            w.bind('<Enter>', on_enter)
            w.bind('<Leave>', on_leave)

    def _clear_detail(self) -> None:
        self._last_detail = None
        self.lbl_tid.configure(text='暂无选中任务')
        self.detail_status_pill.update_badge('-', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'])
        self.detail_target_pill.update_badge('-', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'])
        for lbl in self.meta_labels.values():
            lbl.configure(text='-')
        self.btn_cancel.set_enabled(False)
        self.btn_handover.set_enabled(False)
        self._set_text(self.view_result[1], '左侧暂无任务，点击右上角「+ 新建任务」即可派发。', fg=PALETTE['muted'])
        self._set_text(self.view_prompt[1], '')
        for c in self.view_timeline[2].winfo_children():
            c.destroy()

    def _load_detail(self, task_id: str) -> None:
        try:
            detail = self.ctrl.fetch_detail(task_id)
        except TaskNotFoundError:
            self._clear_detail()
            return
        self._last_detail = detail
        t = detail['task']
        events = detail['events']

        st_label, st_bg, st_fg, st_dot = STATUS_META.get(t['status'], (t['status'], '#1E2430', '#C2CCE0', '#7B879E'))
        tg_label, tg_bg, tg_fg = TARGET_META.get(t['target'], (t['target'].upper(), '#1E2430', '#C2CCE0'))

        self.lbl_tid.configure(text=t['task_id'])
        self.detail_status_pill.update_badge(st_label, bg_fill=st_bg, fg=st_fg, dot=st_dot)
        self.detail_target_pill.update_badge(tg_label, bg_fill=tg_bg, fg=tg_fg)

        self.meta_labels['commander'].configure(text=f"{t['commander']}  (v{t['commander_version']})")
        self.meta_labels['times'].configure(text=f"{fmt_ts(t['created_at'])[5:]}  →  {fmt_short_time(t['updated_at'])}")
        self.meta_labels['session_id'].configure(text=t['result_session_id'] or t['session_id'] or '-')
        self.meta_labels['authorized_root'].configure(text=t['authorized_root'])
        self.meta_labels['effective_cwd'].configure(text=t['effective_cwd'])

        active = t['status'] not in TERMINAL_STATES
        self.btn_cancel.set_enabled(active)
        self.btn_handover.set_enabled(active)

        if t['error_summary']:
            self._set_text(self.view_result[1], t['error_summary'], fg=PALETTE['danger_fg'])
        elif t['result_text']:
            self._set_text(self.view_result[1], t['result_text'], fg=PALETTE['text'])
        else:
            self._set_text(self.view_result[1], '任务正在排队或执行中，完成后结果会自动刷新显示…', fg=PALETTE['muted'])

        self._set_text(self.view_prompt[1], t['prompt'] or '', fg=PALETTE['text_sub'])
        self.lbl_ev_badge.configure(text=f'{len(events)} 条事件')
        self._render_timeline(events)

    def _render_timeline(self, events: list[dict]) -> None:
        host = self.view_timeline[2]
        for c in host.winfo_children():
            c.destroy()
        if not events:
            tk.Label(host, text='暂无事件记录', font=FONT_UI, bg=PALETTE['input'], fg=PALETTE['muted']).pack(anchor='w')
            return
        for idx, ev in enumerate(events):
            row = tk.Frame(host, bg=PALETTE['input'])
            row.pack(fill='x', pady=(0, 8))

            # Left vertical dot + line indicator
            rail = tk.Canvas(row, width=22, height=42, bg=PALETTE['input'], highlightthickness=0)
            rail.pack(side='left', anchor='n')
            dot_col = PALETTE['accent']
            if ev['event_type'] == 'completed':
                dot_col = PALETTE['green']
            elif ev['event_type'] in ('failed', 'cancelled'):
                dot_col = PALETTE['red']
            if idx < len(events) - 1:
                rail.create_line(11, 16, 11, 42, fill=PALETTE['border_hi'], width=2)
            rail.create_oval(6, 5, 16, 15, fill=dot_col, outline='')

            body = tk.Frame(row, bg=PALETTE['card'], padx=12, pady=8, highlightthickness=1, highlightbackground=PALETTE['border'])
            body.pack(side='left', fill='x', expand=True)

            top = tk.Frame(body, bg=PALETTE['card'])
            top.pack(fill='x')
            ev_cn = EVENT_LABELS.get(ev['event_type'], ev['event_type'])
            tk.Label(top, text=f"#{ev['seq']}  {ev_cn}", font=FONT_UI_BOLD, bg=PALETTE['card'], fg=PALETTE['text']).pack(side='left')
            tk.Label(
                top,
                text=f"{ev['actor']} (v{ev['commander_version']}) · {fmt_ts(ev['created_at'])}",
                font=FONT_MONO_SM, bg=PALETTE['card'], fg=PALETTE['muted'],
            ).pack(side='right')

            detail = ev.get('detail') or {}
            if detail:
                tk.Label(
                    body, text=json.dumps(detail, ensure_ascii=False),
                    font=FONT_MONO_SM, bg=PALETTE['card'], fg=PALETTE['text_sub'],
                    anchor='w', justify='left', wraplength=640,
                ).pack(fill='x', pady=(4, 0))

    def _schedule_refresh(self) -> None:
        if self.auto_refresh:
            self.refresh_now()
        self._refresh_job = self.root.after(2000, self._schedule_refresh)

    def _on_toggle_daemon(self) -> None:
        if getattr(self, '_daemon_running', False):
            if not messagebox.askyesno('停止常驻后台', '确定停止后台守护进程？正在执行的任务会尝试等待退出。', parent=self.root):
                return
            self._run_bg(
                self.ctrl.stop_daemon,
                lambda ok: self._set_notice('常驻后台已停止' if ok else '已发停止信号，后台正在收尾'),
                '停止后台',
            )
        else:
            self._run_bg(
                self.ctrl.start_daemon,
                lambda st: self._set_notice(f"常驻后台已启动（PID {st['pid']}）"),
                '启动后台',
            )

    def _on_cancel_task(self) -> None:
        tid = self.selected_tid
        if not tid:
            return
        if not messagebox.askyesno('强制停止 / 撤权', f'确定强制停止并撤回任务 {tid}？这会立即终止对应进程树。', parent=self.root):
            return
        self._run_bg(
            lambda: self.ctrl.force_cancel(tid),
            lambda t: self._set_notice(f"任务 {t['task_id']} 已置为 {t['status']}"),
            '强制停止任务',
        )

    def _on_handover(self) -> None:
        tid = self.selected_tid
        to = self._handover_target
        if not tid or not to:
            return
        self._run_bg(
            lambda: self.ctrl.force_handover(tid, to),
            lambda t: self._set_notice(f"任务 {t['task_id']} 主控已移交 → {t['commander']} (v{t['commander_version']})"),
            '移交主控',
        )

    def _open_new_task_dialog(self) -> None:
        dlg = tk.Toplevel(self.root)
        dlg.title('新建受控后台任务')
        dlg.geometry('660x400')
        dlg.configure(bg=PALETTE['sidebar'])
        dlg.transient(self.root)
        dlg.grab_set()
        _enable_windows_chrome(dlg)

        wrap = tk.Frame(dlg, bg=PALETTE['sidebar'], padx=20, pady=18)
        wrap.pack(fill='both', expand=True)

        tk.Label(wrap, text='新建受控后台任务', font=FONT_H2, bg=PALETTE['sidebar'], fg=PALETTE['text']).pack(anchor='w', pady=(0, 12))

        r1 = tk.Frame(wrap, bg=PALETTE['sidebar'])
        r1.pack(fill='x', pady=(0, 12))
        tk.Label(r1, text='执行目标', font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted']).pack(side='left', padx=(0, 10))
        chosen_target = {'val': 'agy'}
        Seg = SegmentedBar(
            r1, [('agy', 'AGY'), ('codex', 'Codex')], initial='agy',
            on_change=lambda k: chosen_target.__setitem__('val', k), bg_outer=PALETTE['sidebar'],
        )
        Seg.pack(side='left')

        r2 = tk.Frame(wrap, bg=PALETTE['sidebar'])
        r2.pack(fill='x', pady=(0, 12))
        tk.Label(r2, text='工作目录', font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted']).pack(side='left', padx=(0, 10))
        cwd_var = tk.StringVar(value=str(self.ctrl.authorized_root))
        cwd_box = tk.Frame(r2, bg=PALETTE['input'], padx=8, pady=5, highlightthickness=1, highlightbackground=PALETTE['border'])
        cwd_box.pack(side='left', fill='x', expand=True, padx=(0, 8))
        tk.Entry(
            cwd_box, textvariable=cwd_var, bg=PALETTE['input'], fg=PALETTE['text'],
            insertbackground=PALETTE['text'], relief='flat', bd=0, font=FONT_MONO,
        ).pack(fill='x')

        def pick_dir():
            chosen = filedialog.askdirectory(initialdir=cwd_var.get() or str(self.ctrl.authorized_root), parent=dlg)
            if chosen:
                cwd_var.set(chosen)

        RoundedButton(r2, '浏览...', command=pick_dir, width=72, height=30, bg_outer=PALETTE['sidebar']).pack(side='left')

        tk.Label(
            wrap, text=f'任务指令（授权目录上限：{self.ctrl.authorized_root}）',
            font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted'],
        ).pack(anchor='w', pady=(0, 6))
        tbox = tk.Frame(wrap, bg=PALETTE['input'], highlightthickness=1, highlightbackground=PALETTE['border'])
        tbox.pack(fill='both', expand=True, pady=(0, 14))
        txt = tk.Text(
            tbox, height=8, wrap='word', bg=PALETTE['input'], fg=PALETTE['text'],
            insertbackground=PALETTE['text'], selectbackground=PALETTE['card_sel'],
            relief='flat', bd=0, font=FONT_CODE, padx=10, pady=8,
        )
        txt.pack(fill='both', expand=True)
        txt.focus_set()

        btns = tk.Frame(wrap, bg=PALETTE['sidebar'])
        btns.pack(fill='x')
        RoundedButton(btns, '取消', command=dlg.destroy, width=76, height=32, bg_outer=PALETTE['sidebar']).pack(side='right')

        def submit():
            prompt = txt.get('1.0', 'end').strip()
            target = chosen_target['val']
            cwd_raw = cwd_var.get()
            dlg.destroy()

            def on_done(t):
                self.selected_tid = t['task_id']
                self._set_notice(f"任务已入队：{t['task_id']}（后台自动执行中）")

            self._run_bg(
                lambda: self.ctrl.submit_task(target=target, cwd_raw=cwd_raw, prompt=prompt),
                on_done,
                '提交任务',
            )

        RoundedButton(btns, '立即入队执行', command=submit, variant='primary', width=116, height=32, bg_outer=PALETTE['sidebar']).pack(side='right', padx=(0, 8))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Modern native desktop GUI for codex-agy-bridge')
    parser.add_argument('--control-dir', default=os.environ.get('BRIDGE_CONTROL_DIR', str(DEFAULT_CONTROL_DIR)))
    parser.add_argument('--authorized-root', default=_detect_default_auth_root())
    parser.add_argument('--smoke-test', action='store_true', help='Render one frame and exit cleanly')
    args = parser.parse_args(argv)

    if not args.authorized_root.strip():
        sys.stderr.write('FAIL CLOSED: --authorized-root (or BRIDGE_AUTHORIZED_ROOT) is required.\n')
        return 2

    install_dir = Path(__file__).resolve().parent
    ctrl_p = Path(args.control_dir).expanduser()
    ctrl_p.mkdir(parents=True, exist_ok=True)
    control_dir = canonicalize_local_dir(str(ctrl_p), forbidden_overlap=[install_dir])
    authorized_root = canonicalize_local_dir(args.authorized_root, forbidden_overlap=[install_dir, control_dir])

    controller = BridgeGuiController(control_dir=control_dir, authorized_root=authorized_root)
    root = tk.Tk()
    if args.smoke_test:
        root.withdraw()
    app = BridgeConsoleApp(root, controller)
    if args.smoke_test:
        root.update_idletasks()
        root.update()
        if app._refresh_job:
            root.after_cancel(app._refresh_job)
        root.destroy()
        print('GUI_SMOKE_TEST_PASS')
        return 0
    root.mainloop()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
