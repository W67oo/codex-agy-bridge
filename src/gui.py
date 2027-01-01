"""Monet light-theme native Windows desktop GUI for codex-agy-bridge.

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
    # Monet Light (Giverny / Water Lilies) — airy ivory paper & misty botanical accents
    'bg': '#F6F4EF',             # warm linen ivory canvas
    'sidebar': '#EFECE5',        # soft parchment header & rail
    'card': '#FFFFFF',           # porcelain white cards
    'card_hover': '#F3F6F9',     # hint of pond mist on hover
    'card_sel': '#E6EEF5',       # Giverny sky-blue wash
    'elevated': '#E8E4DC',       # soft warm stone tray
    'input': '#FAF9F6',          # warm alabaster code/timeline surface
    'field': '#FFFFFF',          # floating white search pill
    'border': '#E2DDD3',         # delicate warm hairline
    'border_hi': '#89A6C4',      # Monet iris blue focus border
    'text': '#2B323E',           # soft slate ink (never harsh #000)
    'text_sub': '#525B6B',       # dusk slate body text
    'muted': '#7D8492',          # misty violet-grey metadata
    'accent': '#4E7496',         # Monet pond blue
    'accent_bg': '#4E7496',      # primary filled button
    'accent_hover': '#3F617F',   # primary hover
    'on_primary': '#FFFFFF',     # crisp white ink on pond blue
    'primary_container': '#FFFFFF',
    'on_primary_container': '#2E5170',
    'danger_bg': '#F6E6E7',      # muted lotus rose
    'danger_hover': '#EDD6D8',
    'danger_fg': '#9A4047',      # poppy ink
    'danger_bd': '#E4C4C7',
    'btn_bg': '#FFFFFF',         # clean porcelain secondary button
    'btn_hover': '#F0ECE4',
    'btn_dis_bg': '#F0EDE7',
    'btn_dis_fg': '#ABA8A1',
    'green': '#4A8969',          # water-lily sage
    'red': '#C16269',            # dusty rose
    'lotus': '#C98A95',          # soft lotus blossom accent
}

STATUS_META = {
    'completed': ('已完成', '#E3EFE8', '#2E6A4E', '#579876'),
    'running': ('执行中', '#E2ECF5', '#345B80', '#5A89B4'),
    'queued': ('排队中', '#F6EFE0', '#8A6421', '#C99A44'),
    'cancelling': ('取消中', '#F6EFE0', '#8A6421', '#C99A44'),
    'needs_check': ('待核查', '#F7EAE0', '#96542B', '#CF8354'),
    'failed': ('失败', '#F6E5E6', '#9C4148', '#C86A71'),
    'cancelled': ('已取消', '#ECE8F2', '#5D4D75', '#8C7AA6'),
}

TARGET_META = {
    'agy': ('AGY', '#E4EDF6', '#355D82'),
    'codex': ('Codex', '#E3EFE9', '#2E6750'),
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
        val = ctypes.c_int(0)  # Light title bar to match Monet ivory header
        for attr in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(val), ctypes.sizeof(val)
            )
    except Exception:
        pass


import math


def _round_rect(canvas: tk.Canvas, x1: float, y1: float, x2: float, y2: float, r: float, **kw) -> int:
    r = max(0.0, min(r, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    if r < 0.5:
        return canvas.create_rectangle(x1, y1, x2, y2, **kw)
    steps = 12
    pts: list[float] = []
    # True circular-arc corners for silky smooth anti-aliased curves (no pinched splines)
    corners = (
        (x2 - r, y1 + r, -90.0, 0.0),     # top-right
        (x2 - r, y2 - r, 0.0, 90.0),      # bottom-right
        (x1 + r, y2 - r, 90.0, 180.0),    # bottom-left
        (x1 + r, y1 + r, 180.0, 270.0),   # top-left
    )
    for cx, cy, start, end in corners:
        for i in range(steps + 1):
            ang = math.radians(start + (end - start) * (i / steps))
            pts.extend((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    kw.pop('smooth', None)
    kw.pop('splinesteps', None)
    return canvas.create_polygon(pts, **kw)


class RoundedButton(tk.Canvas):
    """Material Design 3 capsule/pill button with filled, tonal, danger, and outlined states."""

    def __init__(
        self,
        parent,
        text: str,
        command=None,
        *,
        variant: str = 'ghost',
        width: int = 92,
        height: int = 34,
        radius: int | None = None,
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
        self._r = (height / 2.0) if radius is None else radius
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
            return bg, bg, PALETTE['on_primary']
        if self._variant == 'danger':
            bg = PALETTE['danger_hover'] if self._hover else PALETTE['danger_bg']
            return bg, PALETTE['danger_bd'], PALETTE['danger_fg']
        if self._variant == 'tonal':
            bg = '#D9E5F0' if self._hover else '#E4EDF5'
            return bg, '#CBD9E6', PALETTE['on_primary_container']
        # Clean porcelain outlined button
        bg = PALETTE['btn_hover'] if self._hover else PALETTE['btn_bg']
        bd = PALETTE['border_hi'] if self._hover else PALETTE['border']
        fg = PALETTE['on_primary_container'] if self._hover else PALETTE['text']
        return bg, bd, fg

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
        if self._text != text:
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
        sig = (text, bg_fill, fg, dot, bg_outer)
        if getattr(self, '_badge_sig', None) == sig:
            return
        self._badge_sig = sig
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


class RoundedCard(tk.Canvas):
    """Smooth anti-aliased rounded container with an embedded inner tk.Frame."""

    def __init__(
        self,
        parent,
        *,
        bg_fill: str | None = None,
        outline: str | None = None,
        radius: int = 16,
        padx: int = 16,
        pady: int = 14,
        bg_outer: str | None = None,
        fixed_height: int | None = None,
    ) -> None:
        self._outer = bg_outer or parent.cget('bg')
        self._fill = bg_fill if bg_fill is not None else PALETTE['card']
        self._outline = outline if outline is not None else PALETTE['border']
        self._r = radius
        self._padx = padx
        self._pady = pady
        self._fixed_h = fixed_height
        self._auto_h = fixed_height is None
        init_h = fixed_height if fixed_height is not None else 60
        super().__init__(parent, bg=self._outer, highlightthickness=0, bd=0, height=init_h, width=60)
        self.body = tk.Frame(self, bg=self._fill, bd=0, highlightthickness=0)
        self._win = self.create_window(padx, pady, window=self.body, anchor='nw')
        self._cw = 0
        self._ch = 0
        self.bind('<Configure>', self._on_resize)
        if self._auto_h:
            self.body.bind('<Configure>', self._on_body_resize)

    def _draw_bg(self) -> None:
        self.delete('rc_bg')
        if self._cw < 4 or self._ch < 4:
            return
        w_line = 1 if self._outline else 0
        _round_rect(
            self, 1, 1, self._cw - 1, self._ch - 1, self._r,
            fill=self._fill, outline=(self._outline or ''), width=w_line, tags='rc_bg',
        )
        self.tag_lower('rc_bg')

    def _on_resize(self, e) -> None:
        if e.width == self._cw and e.height == self._ch:
            return
        self._cw = e.width
        self._ch = e.height
        inner_w = max(1, e.width - self._padx * 2)
        if self._fixed_h is not None:
            inner_h = max(1, e.height - self._pady * 2)
            self.itemconfigure(self._win, width=inner_w, height=inner_h)
        else:
            self.itemconfigure(self._win, width=inner_w)
        self._draw_bg()

    def _on_body_resize(self, e) -> None:
        desired_h = e.height + self._pady * 2 + 2
        if desired_h != self._ch:
            self.configure(height=desired_h)
            self._ch = desired_h
            self._draw_bg()

    def set_style(self, *, bg_fill: str | None = None, outline: str | None = None) -> None:
        if bg_fill is not None:
            self._fill = bg_fill
            self.body.configure(bg=bg_fill)
        if outline is not None:
            self._outline = outline
        self._draw_bg()


class SegmentedBar(tk.Canvas):
    """Smooth full-capsule segmented tray with floating white active capsule."""

    def __init__(
        self,
        parent,
        options: list[tuple[str, str]],
        initial: str,
        on_change,
        *,
        bg_outer: str | None = None,
        height: int = 34,
        pad_x: int = 12,
        expand: bool = False,
    ) -> None:
        outer = bg_outer or parent.cget('bg')
        super().__init__(parent, bg=outer, height=height, width=10, highlightthickness=0, bd=0, cursor='hand2')
        self._seg_items = options
        self._seg_val = initial
        self._seg_cb = on_change
        self._seg_h = height
        self._seg_pad_x = pad_x
        self._seg_expand = expand
        self._seg_hover: str | None = None
        self._seg_boxes: list[tuple[str, float, float, str]] = []

        # Measure natural width so pack(side='left') fits crisply
        total = 6.0
        for _k, title in options:
            tmp = self.create_text(0, 0, text=title, font=FONT_UI_SM_BOLD, anchor='w')
            bb = self.bbox(tmp)
            self.delete(tmp)
            tw = (bb[2] - bb[0]) if bb else len(title) * 12
            total += tw + pad_x * 2 + 2
        self.configure(width=int(total))

        self.bind('<Configure>', lambda _e: self._paint())
        self.bind('<Motion>', self._on_motion)
        self.bind('<Leave>', self._on_leave)
        self.bind('<ButtonRelease-1>', self._on_click)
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

    def _hit(self, x: float) -> str | None:
        for key, x1, x2, _title in self._seg_boxes:
            if x1 <= x <= x2:
                return key
        return None

    def _on_motion(self, e) -> None:
        hit = self._hit(e.x)
        if hit != self._seg_hover:
            self._seg_hover = hit
            self._paint()

    def _on_leave(self, _e) -> None:
        if self._seg_hover is not None:
            self._seg_hover = None
            self._paint()

    def _on_click(self, e) -> None:
        hit = self._hit(e.x)
        if hit is not None:
            self.select(hit)

    def _paint(self) -> None:
        self.delete('all')
        w = max(self.winfo_width(), int(float(self.cget('width'))))
        h = self._seg_h
        if w < 10:
            return
        _round_rect(self, 1, 1, w - 1, h - 1, (h - 2) / 2.0, fill=PALETTE['elevated'], outline='')
        pad = 3.0
        n = max(1, len(self._seg_items))
        inner_w = w - pad * 2
        self._seg_boxes = []
        if self._seg_expand:
            sw = inner_w / n
            x = pad
            for key, title in self._seg_items:
                self._seg_boxes.append((key, x, x + sw, title))
                x += sw
        else:
            widths = []
            for _k, title in self._seg_items:
                tmp = self.create_text(0, 0, text=title, font=FONT_UI_SM_BOLD, anchor='w')
                bb = self.bbox(tmp)
                self.delete(tmp)
                widths.append(((bb[2] - bb[0]) if bb else len(title) * 12) + self._seg_pad_x * 2)
            scale = inner_w / max(1.0, sum(widths))
            x = pad
            for (key, title), raw_w in zip(self._seg_items, widths):
                sw = raw_w * scale
                self._seg_boxes.append((key, x, x + sw, title))
                x += sw

        r_in = (h - pad * 2) / 2.0
        for key, x1, x2, title in self._seg_boxes:
            if key == self._seg_val:
                _round_rect(self, x1, pad, x2, h - pad, r_in, fill=PALETTE['card'], outline=PALETTE['border'], width=1)
                fg = PALETTE['on_primary_container']
            elif key == self._seg_hover:
                _round_rect(self, x1, pad, x2, h - pad, r_in, fill='#F3F0EA', outline='')
                fg = PALETTE['text']
            else:
                fg = PALETTE['text_sub']
            self.create_text((x1 + x2) / 2.0, h / 2.0, text=title, fill=fg, font=FONT_UI_SM_BOLD)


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
        self._last_cards_sig = None
        self._last_detail_sig = None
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
        c = tk.Canvas(parent, width=34, height=34, bg=PALETTE['sidebar'], highlightthickness=0)
        _round_rect(c, 1, 1, 33, 33, 13, fill='#E2ECF5', outline='#CFDDE9', width=1)
        c.create_line(12, 17, 22, 17, fill=PALETTE['lotus'], width=2)
        c.create_oval(8, 13, 16, 21, fill=PALETTE['accent'], outline='')
        c.create_oval(18, 13, 26, 21, fill=PALETTE['green'], outline='')
        return c

    def _build_ui(self) -> None:
        # 1. Top Header Bar (Light Parchment)
        header = tk.Frame(self.root, bg=PALETTE['sidebar'], padx=20, pady=14)
        header.pack(fill='x', side='top')

        h_left = tk.Frame(header, bg=PALETTE['sidebar'])
        h_left.pack(side='left')
        self._build_logo(h_left).pack(side='left', padx=(0, 12))
        title_box = tk.Frame(h_left, bg=PALETTE['sidebar'])
        title_box.pack(side='left')
        tk.Label(title_box, text='Codex · AGY 协作台', font=FONT_TITLE, bg=PALETTE['sidebar'], fg=PALETTE['text']).pack(anchor='w')
        tk.Label(title_box, text='本地隔离沙箱 · 独立常驻后台 · 零端口控制面', font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted']).pack(anchor='w')

        self.daemon_pill = PillBadge(
            h_left, '检测后台...', bg_fill=PALETTE['elevated'], fg=PALETTE['muted'],
            dot=PALETTE['muted'], bg_outer=PALETTE['sidebar'], height=28, pad_x=12,
        )
        self.daemon_pill.pack(side='left', padx=(18, 0))

        # Right metrics + action buttons
        h_right = tk.Frame(header, bg=PALETTE['sidebar'])
        h_right.pack(side='right')

        self.metric_pills: dict[str, PillBadge] = {}
        for key, label, bgf, fg in (
            ('active', '进行中 0', '#E2ECF5', '#345B80'),
            ('completed', '完成 0', '#E3EFE8', '#2E6A4E'),
            ('issue', '异常 0', '#F6E5E6', '#9C4148'),
        ):
            p = PillBadge(h_right, label, bg_fill=bgf, fg=fg, bg_outer=PALETTE['sidebar'], height=26, pad_x=10)
            p.pack(side='left', padx=(0, 6))
            self.metric_pills[key] = p

        tk.Frame(h_right, width=1, height=22, bg=PALETTE['border']).pack(side='left', padx=10)

        self.btn_daemon_toggle = RoundedButton(
            h_right, '停止后台', command=self._on_toggle_daemon, variant='tonal', width=88, height=34, bg_outer=PALETTE['sidebar']
        )
        self.btn_daemon_toggle.pack(side='left', padx=(0, 8))

        RoundedButton(
            h_right, '刷新', command=self.refresh_now, variant='ghost', width=64, height=34, bg_outer=PALETTE['sidebar']
        ).pack(side='left', padx=(0, 8))

        RoundedButton(
            h_right, '+ 新建任务', command=self._open_new_task_dialog, variant='primary', width=106, height=34, bg_outer=PALETTE['sidebar']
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

        # Search bar (Smooth capsule search pill)
        search_card = RoundedCard(
            left_ctrl, bg_fill=PALETTE['field'], outline=PALETTE['border'],
            radius=18, padx=14, pady=7, bg_outer=PALETTE['sidebar'], fixed_height=36,
        )
        search_card.pack(fill='x', pady=(0, 10))
        tk.Label(search_card.body, text='⌕', font=('Segoe UI Symbol', 11), bg=PALETTE['field'], fg=PALETTE['muted']).pack(side='left', padx=(0, 8))
        ent_search = tk.Entry(
            search_card.body, textvariable=self.search_var, bg=PALETTE['field'], fg=PALETTE['text'],
            insertbackground=PALETTE['accent'], relief='flat', bd=0, font=FONT_UI,
        )
        ent_search.pack(side='left', fill='x', expand=True)
        self.search_var.trace_add('write', lambda *_: self._render_task_cards())

        self.filter_bar = SegmentedBar(
            left_ctrl,
            [('', '全部'), ('active', '进行中'), ('completed', '已完成'), ('issue', '异常')],
            initial='',
            on_change=lambda _k: self.refresh_now(),
            bg_outer=PALETTE['sidebar'],
            height=34,
            expand=True,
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

        # Detail Header Card (Smooth rounded porcelain card)
        self.detail_header_card = RoundedCard(
            right_col, bg_fill=PALETTE['card'], outline=PALETTE['border'],
            radius=24, padx=22, pady=18, bg_outer=PALETTE['bg'],
        )
        self.detail_header_card.pack(fill='x', pady=(0, 14))
        self.detail_header = self.detail_header_card.body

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

        # Detail Content Card with Rounded Segmented Tabs
        content_card_shell = RoundedCard(
            right_col, bg_fill=PALETTE['card'], outline=PALETTE['border'],
            radius=24, padx=22, pady=18, bg_outer=PALETTE['bg'], fixed_height=420,
        )
        content_card_shell.pack(fill='both', expand=True)
        content_card = content_card_shell.body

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

    def _make_code_view(self, parent) -> tuple[RoundedCard, tk.Text]:
        wrap = RoundedCard(
            parent, bg_fill=PALETTE['input'], outline=PALETTE['border'],
            radius=18, padx=12, pady=10, bg_outer=PALETTE['card'], fixed_height=320,
        )
        txt = tk.Text(
            wrap.body, wrap='word', bg=PALETTE['input'], fg=PALETTE['text'],
            insertbackground=PALETTE['text'], selectbackground=PALETTE['card_sel'],
            relief='flat', bd=0, font=FONT_CODE, padx=8, pady=6, spacing1=2, spacing3=2,
        )
        sb = tk.Scrollbar(wrap.body, orient='vertical', command=txt.yview, width=8)
        txt.configure(yscrollcommand=sb.set, state='disabled')
        txt.pack(side='left', fill='both', expand=True)
        sb.pack(side='right', fill='y')
        return wrap, txt

    def _make_timeline_view(self, parent) -> tuple[RoundedCard, tk.Canvas, tk.Frame, int]:
        wrap = RoundedCard(
            parent, bg_fill=PALETTE['input'], outline=PALETTE['border'],
            radius=18, padx=12, pady=10, bg_outer=PALETTE['card'], fixed_height=320,
        )
        cv = tk.Canvas(wrap.body, bg=PALETTE['input'], highlightthickness=0, bd=0)
        sb = tk.Scrollbar(wrap.body, orient='vertical', command=cv.yview, width=8)
        inner = tk.Frame(cv, bg=PALETTE['input'], padx=12, pady=10)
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
                    bg_fill='#E3EFE8', fg='#2E6A4E', dot='#579876',
                )
                self.btn_daemon_toggle.set_text('停止后台')
            else:
                self.daemon_pill.update_badge(
                    '后台已停止', bg_fill='#F6E5E6', fg='#9C4148', dot='#C86A71',
                )
                self.btn_daemon_toggle.set_text('启动后台')

            c = snap['counts']
            self.metric_pills['active'].update_badge(f"进行中 {c['active']}", bg_fill='#E2ECF5', fg='#345B80')
            self.metric_pills['completed'].update_badge(f"完成 {c['completed']}", bg_fill='#E3EFE8', fg='#2E6A4E')
            self.metric_pills['issue'].update_badge(f"异常 {c['issue']}", bg_fill='#F6E5E6', fg='#9C4148')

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
        if not tasks:
            empty_sig = ('empty',)
            if self._last_cards_sig == empty_sig:
                return
            self._last_cards_sig = empty_sig
            for child in self.cards_host.winfo_children():
                child.destroy()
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

        cards_sig = (
            self.selected_tid,
            tuple(
                (
                    t['task_id'], t['status'], t['target'],
                    t['commander'], t['commander_version'],
                    t['updated_at'], t['error_summary'],
                    (t['result_text'] or '')[:60], (t['prompt'] or '')[:60],
                )
                for t in tasks
            ),
        )
        if cards_sig != self._last_cards_sig:
            self._last_cards_sig = cards_sig
            for child in self.cards_host.winfo_children():
                child.destroy()
            for t in tasks:
                self._create_task_card(t, selected=(t['task_id'] == self.selected_tid))

        if self.selected_tid:
            self._load_detail(self.selected_tid)

    def _create_task_card(self, t: dict, *, selected: bool) -> None:
        tid = t['task_id']
        st_label, st_bg, st_fg, st_dot = STATUS_META.get(t['status'], (t['status'], '#ECE8E0', '#525B6B', '#7D8492'))
        tg_label, tg_bg, tg_fg = TARGET_META.get(t['target'], (t['target'].upper(), '#ECE8E0', '#525B6B'))

        bg = PALETTE['card_sel'] if selected else PALETTE['card']
        bd = PALETTE['border_hi'] if selected else PALETTE['border']
        title_fg = PALETTE['on_primary_container'] if selected else PALETTE['text']
        sub_fg = '#3F4C5E' if selected else PALETTE['text_sub']
        meta_fg = '#647488' if selected else PALETTE['muted']

        card = RoundedCard(
            self.cards_host, bg_fill=bg, outline=bd,
            radius=20, padx=15, pady=12, bg_outer=PALETTE['sidebar'],
        )
        card.configure(cursor='hand2')
        card.pack(fill='x', pady=(0, 8))
        inner = card.body

        # Row 1: target pill + task_id + status pill
        r1 = tk.Frame(inner, bg=bg)
        r1.pack(fill='x')
        p_tg = PillBadge(r1, tg_label, bg_fill=tg_bg, fg=tg_fg, bg_outer=bg, height=20, pad_x=7)
        p_tg.pack(side='left', padx=(0, 7))
        l_tid = tk.Label(r1, text=tid, font=FONT_MONO, bg=bg, fg=title_fg)
        l_tid.pack(side='left')
        p_st = PillBadge(r1, st_label, bg_fill=st_bg, fg=st_fg, dot=st_dot, bg_outer=bg, height=20, pad_x=7)
        p_st.pack(side='right')

        # Row 2: summary preview
        raw_prev = (t['error_summary'] or t['result_text'] or t['prompt']).replace('\n', ' ').strip()
        if len(raw_prev) > 46:
            raw_prev = raw_prev[:45] + '…'
        l_prev = tk.Label(inner, text=raw_prev or '(空)', font=FONT_UI, bg=bg, fg=sub_fg, anchor='w')
        l_prev.pack(fill='x', pady=(7, 5))

        # Row 3: commander + timestamp
        r3 = tk.Frame(inner, bg=bg)
        r3.pack(fill='x')
        l_cmd = tk.Label(r3, text=f"主控 {t['commander']} · v{t['commander_version']}", font=FONT_UI_SM, bg=bg, fg=meta_fg)
        l_cmd.pack(side='left')
        l_tm = tk.Label(r3, text=fmt_short_time(t['updated_at']), font=FONT_MONO_SM, bg=bg, fg=meta_fg)
        l_tm.pack(side='right')

        widgets = (card, inner, r1, l_tid, l_prev, r3, l_cmd, l_tm, p_tg, p_st)

        def on_click(_e, task_id=tid):
            if self.selected_tid != task_id:
                self.selected_tid = task_id
                self._render_task_cards()

        def on_enter(_e):
            if not selected:
                card.set_style(bg_fill=PALETTE['card_hover'], outline=PALETTE['border_hi'])
                for w in (r1, l_tid, l_prev, r3, l_cmd, l_tm):
                    w.configure(bg=PALETTE['card_hover'])
                p_tg.configure(bg=PALETTE['card_hover'])
                p_st.configure(bg=PALETTE['card_hover'])

        def on_leave(_e):
            if not selected:
                card.set_style(bg_fill=PALETTE['card'], outline=PALETTE['border'])
                for w in (r1, l_tid, l_prev, r3, l_cmd, l_tm):
                    w.configure(bg=PALETTE['card'])
                p_tg.configure(bg=PALETTE['card'])
                p_st.configure(bg=PALETTE['card'])

        for w in widgets:
            w.bind('<Button-1>', on_click)
            w.bind('<Enter>', on_enter)
            w.bind('<Leave>', on_leave)

    def _clear_detail(self) -> None:
        self._last_detail = None
        self._last_detail_sig = None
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

        detail_sig = (
            t['task_id'], t['status'], t['target'],
            t['commander'], t['commander_version'],
            t['updated_at'], t['result_session_id'], t['session_id'],
            t['error_summary'], t['result_text'], t['prompt'],
            len(events), (events[-1]['seq'] if events else 0),
        )
        if detail_sig == self._last_detail_sig:
            return
        self._last_detail_sig = detail_sig

        st_label, st_bg, st_fg, st_dot = STATUS_META.get(t['status'], (t['status'], '#ECE8E0', '#525B6B', '#7D8492'))
        tg_label, tg_bg, tg_fg = TARGET_META.get(t['target'], (t['target'].upper(), '#ECE8E0', '#525B6B'))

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

            body_card = RoundedCard(
                row, bg_fill=PALETTE['card'], outline=PALETTE['border'],
                radius=18, padx=16, pady=10, bg_outer=PALETTE['input'],
            )
            body_card.pack(side='left', fill='x', expand=True)
            body = body_card.body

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
        cwd_box = RoundedCard(
            r2, bg_fill=PALETTE['field'], outline=PALETTE['border'],
            radius=16, padx=12, pady=6, bg_outer=PALETTE['sidebar'], fixed_height=34,
        )
        cwd_box.pack(side='left', fill='x', expand=True, padx=(0, 8))
        tk.Entry(
            cwd_box.body, textvariable=cwd_var, bg=PALETTE['field'], fg=PALETTE['text'],
            insertbackground=PALETTE['accent'], relief='flat', bd=0, font=FONT_MONO,
        ).pack(fill='x')

        def pick_dir():
            chosen = filedialog.askdirectory(initialdir=cwd_var.get() or str(self.ctrl.authorized_root), parent=dlg)
            if chosen:
                cwd_var.set(chosen)

        RoundedButton(r2, '浏览...', command=pick_dir, width=72, height=32, bg_outer=PALETTE['sidebar']).pack(side='left')

        tk.Label(
            wrap, text=f'任务指令（授权目录上限：{self.ctrl.authorized_root}）',
            font=FONT_UI_SM, bg=PALETTE['sidebar'], fg=PALETTE['muted'],
        ).pack(anchor='w', pady=(0, 6))
        tbox = RoundedCard(
            wrap, bg_fill=PALETTE['field'], outline=PALETTE['border'],
            radius=14, padx=10, pady=8, bg_outer=PALETTE['sidebar'], fixed_height=170,
        )
        tbox.pack(fill='both', expand=True, pady=(0, 14))
        txt = tk.Text(
            tbox.body, height=8, wrap='word', bg=PALETTE['field'], fg=PALETTE['text'],
            insertbackground=PALETTE['accent'], selectbackground=PALETTE['card_sel'],
            relief='flat', bd=0, font=FONT_CODE, padx=4, pady=2,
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
