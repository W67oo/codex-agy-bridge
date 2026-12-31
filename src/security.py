"""Fail-closed path validation, Windows reparse-point checks, binary pinning, and env sanitization."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import sys
from urllib.parse import unquote, urlparse

POLICY_VERSION = 'p0-sandbox-v1'

# Pinned standalone binaries (Windows x64, verified in Phase 0 baseline)
PINNED_BINARIES = {
    'agy': {
        'rel': ('agy', 'bin', 'agy.exe'),
        'sha256': 'f18b9a1d03728bf95d69d9ad133a7588ef48f631b4a7920f25c8e96e7bb10d67',
        'version': '1.6.7',
    },
    'codex': {
        'rel': ('Programs', 'OpenAI', 'Codex', 'bin', 'codex.exe'),
        'sha256': '1ced3037c27ab68bd7e53e7ef5801293fea743ec7474b6318d2788c8d0bbf9a2',
        'version': '0.180.0',
    },
}

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

RESERVED_WIN_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
}

SENSITIVE_DIR_NAMES = {
    '.codex', '.gemini', '.agents', '.ssh', '.aws', '.gnupg', '.kube',
}

_kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
_kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetFileAttributesW.restype = wintypes.DWORD
_kernel32.GetLongPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_kernel32.GetLongPathNameW.restype = wintypes.DWORD


class SecurityError(ValueError):
    """Raised when a path, binary, or authorization boundary check fails closed."""


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest().lower()


def resolve_pinned_binary(target: str, expected_sha256: str | None = None) -> tuple[Path, str]:
    """Resolve and SHA-256 verify standalone AGY or Codex binary (fail closed, no PATH fallback)."""
    if target not in PINNED_BINARIES:
        raise SecurityError(f'Unsupported target: {target}')
    local_app_data = os.environ.get('LOCALAPPDATA')
    if not local_app_data:
        raise SecurityError('LOCALAPPDATA not set')
    spec = PINNED_BINARIES[target]
    path = Path(local_app_data).joinpath(*spec['rel'])
    if not path.is_file():
        raise SecurityError(f'Standalone {target} CLI missing')
    actual_sha = file_sha256(path)
    pin = expected_sha256 or spec['sha256']
    if pin and actual_sha != pin.lower():
        raise SecurityError(f'Standalone {target} CLI hash mismatch (fail closed on unverified binary)')
    return path, actual_sha


def _get_long_path(raw: str) -> str:
    buf_len = _kernel32.GetLongPathNameW(raw, None, 0)
    if buf_len == 0:
        err = ctypes.get_last_error()
        raise SecurityError(f'Cannot canonicalize path (WinError {err})')
    buf = ctypes.create_unicode_buffer(buf_len)
    out_len = _kernel32.GetLongPathNameW(raw, buf, buf_len)
    if out_len == 0 or out_len >= buf_len:
        raise SecurityError('Failed to expand Windows long path name')
    return buf.value


def is_reparse_point(path: Path) -> bool:
    attrs = _kernel32.GetFileAttributesW(str(path))
    if attrs == INVALID_FILE_ATTRIBUTES:
        return False
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def safe_rmtree(target: Path) -> None:
    """Recursively delete `target` without ever descending into NTFS junctions or symlinks."""
    if not target.exists() and not is_reparse_point(target):
        return
    if is_reparse_point(target):
        try:
            target.unlink()
        except OSError:
            try:
                target.rmdir()
            except OSError:
                pass
        return
    if not target.is_dir():
        try:
            target.unlink()
        except OSError:
            pass
        return
    # Top-down traversal using os.scandir; unlink/rmdir reparse points without recursing into them
    stack = [target]
    dirs_to_remove: list[Path] = []
    while stack:
        cur = stack.pop()
        if is_reparse_point(cur):
            try:
                cur.rmdir()
            except OSError:
                try:
                    cur.unlink()
                except OSError:
                    pass
            continue
        dirs_to_remove.append(cur)
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    p = Path(entry.path)
                    if is_reparse_point(p):
                        try:
                            p.rmdir()
                        except OSError:
                            try:
                                p.unlink()
                            except OSError:
                                pass
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(p)
                    else:
                        try:
                            p.unlink()
                        except OSError:
                            pass
        except OSError:
            pass
    for d in reversed(dirs_to_remove):
        try:
            d.rmdir()
        except OSError:
            pass


def assert_no_reparse_segments(path: Path) -> None:
    """Walk every path segment from drive root down to target and reject any reparse point."""
    parts = path.parts
    if not parts:
        raise SecurityError('Empty path')
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        attrs = _kernel32.GetFileAttributesW(str(cur))
        if attrs == INVALID_FILE_ATTRIBUTES:
            raise SecurityError(f'Path segment does not exist: {part}')
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise SecurityError('Reparse point (symlink/junction/mount point) rejected')


def _check_raw_path_syntax(raw: str) -> None:
    if not raw or not raw.strip():
        raise SecurityError('Empty path rejected')
    if '\x00' in raw:
        raise SecurityError('NUL byte in path rejected')
    s = raw.strip()
    if s.startswith('\\\\') or s.startswith('//'):
        raise SecurityError('UNC or device path rejected')
    # Must be absolute local drive path: e.g. C:\... or C:/...
    if not re.match(r'^[A-Za-z]:[\\/]', s):
        raise SecurityError('Path must be an absolute local drive path (no relative or drive-relative paths)')
    # Reject NTFS Alternate Data Streams (colon anywhere after drive letter)
    if ':' in s[2:]:
        raise SecurityError('NTFS alternate data stream syntax rejected')
    # Reject explicit traversal segments before resolution
    normalized_parts = re.split(r'[\\/]+', s[3:])
    if any(seg in ('..', '.') for seg in normalized_parts if seg):
        raise SecurityError('Relative traversal segments (. or ..) rejected')


def _forbidden_system_paths() -> list[Path]:
    paths: list[Path] = []
    for var in ('SystemRoot', 'WINDIR', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'PUBLIC', 'USERPROFILE', 'TEMP', 'TMP', 'LOCALAPPDATA', 'APPDATA'):
        val = os.environ.get(var)
        if val:
            try:
                paths.append(Path(_get_long_path(val)).resolve())
            except Exception:
                pass
    return paths


def _paths_overlap(a: Path, b: Path) -> bool:
    a_s = os.path.normcase(str(a))
    b_s = os.path.normcase(str(b))
    if a_s == b_s:
        return True
    try:
        Path(a_s).relative_to(Path(b_s))
        return True
    except ValueError:
        pass
    try:
        Path(b_s).relative_to(Path(a_s))
        return True
    except ValueError:
        return False


def is_within(child: Path, parent: Path) -> bool:
    c = Path(os.path.normcase(str(child)))
    p = Path(os.path.normcase(str(parent)))
    try:
        c.relative_to(p)
        return True
    except ValueError:
        return False


def canonicalize_local_dir(
    raw_path: str,
    *,
    forbidden_exact: list[Path] | None = None,
    forbidden_overlap: list[Path] | None = None,
) -> Path:
    """Validate and canonicalize an existing local directory path (fail closed)."""
    _check_raw_path_syntax(raw_path)
    long_str = _get_long_path(raw_path.strip())
    p = Path(long_str)
    if not p.is_dir():
        raise SecurityError('Target directory does not exist')
    # Reject drive root (e.g. C:\)
    if len(p.parts) <= 1:
        raise SecurityError('Volume root rejected')
    assert_no_reparse_segments(p)
    resolved = p.resolve(strict=True)
    if os.path.normcase(str(resolved)) != os.path.normcase(str(p)):
        raise SecurityError('Path alias or symlink mismatch rejected')
    # Reject sensitive dot-directories anywhere in path
    for seg in resolved.parts[1:]:
        if seg.lower() in SENSITIVE_DIR_NAMES:
            raise SecurityError(f'Sensitive directory component rejected: {seg}')
    # Reject exact system/profile/temp roots AND inside SystemRoot / ProgramFiles / ProgramData / Public
    strict_subtrees = []
    exact_only = list(forbidden_exact or [])
    for var in ('SystemRoot', 'WINDIR', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'PUBLIC'):
        val = os.environ.get(var)
        if val:
            try:
                strict_subtrees.append(Path(_get_long_path(val)).resolve())
            except Exception:
                pass
    for var in ('USERPROFILE', 'TEMP', 'TMP', 'LOCALAPPDATA', 'APPDATA'):
        val = os.environ.get(var)
        if val:
            try:
                exact_only.append(Path(_get_long_path(val)).resolve())
            except Exception:
                pass
    # Also forbid official CodexAgyBridge, agy CLI, OpenAI Codex CLI install dirs
    local_app = os.environ.get('LOCALAPPDATA')
    if local_app:
        for rel in (('CodexAgyBridge',), ('agy',), ('Programs', 'OpenAI')):
            cand = Path(local_app).joinpath(*rel)
            if cand.exists():
                try:
                    strict_subtrees.append(Path(_get_long_path(str(cand))).resolve())
                except Exception:
                    pass
    norm_res = os.path.normcase(str(resolved))
    for ex in exact_only:
        if norm_res == os.path.normcase(str(ex)):
            raise SecurityError('System/profile/temp root directory rejected')
    for sub in strict_subtrees:
        if is_within(resolved, sub) or is_within(sub, resolved):
            raise SecurityError('Path overlaps protected system or CLI directory')
    for ov in (forbidden_overlap or []):
        if _paths_overlap(resolved, ov):
            raise SecurityError('Path overlaps bridge install or control directory')
    return resolved


def parse_file_uri(uri: str) -> str:
    """Convert an MCP file:// URI to a local Windows drive path (reject non-file/UNC)."""
    parsed = urlparse(uri)
    if parsed.scheme.lower() != 'file':
        raise SecurityError('Non-file MCP root URI rejected')
    if parsed.netloc and parsed.netloc.lower() not in ('', 'localhost'):
        raise SecurityError('Remote/UNC MCP root URI rejected')
    path = unquote(parsed.path)
    if re.match(r'^/[A-Za-z]:', path):
        path = path[1:]
    return str(PureWindowsPath(path))


def intersect_roots(
    authorized_root: Path,
    mcp_root_uris: list[str] | None,
    *,
    forbidden_overlap: list[Path],
) -> list[Path]:
    """Compute effective allowed roots = authorized_root intersected with validated MCP roots."""
    if mcp_root_uris is None:
        return [authorized_root]
    if not mcp_root_uris:
        raise SecurityError('Host advertised roots capability but returned empty roots list')
    effective: list[Path] = []
    for uri in mcp_root_uris:
        raw = parse_file_uri(uri)
        cand = canonicalize_local_dir(raw, forbidden_overlap=forbidden_overlap)
        if is_within(cand, authorized_root):
            effective.append(cand)
        elif is_within(authorized_root, cand):
            effective.append(authorized_root)
    if not effective:
        raise SecurityError('Intersection of authorized root and MCP roots is empty')
    # Deduplicate preserving order
    seen: set[str] = set()
    uniq: list[Path] = []
    for p in effective:
        k = os.path.normcase(str(p))
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


def validate_relative_subpath(root: Path, rel: str, *, allow_missing_leaf: bool = False) -> Path:
    """Validate a relative path strictly inside root with zero reparse-point traversal."""
    if not isinstance(rel, str):
        raise SecurityError('Path must be a string')
    s = rel.strip()
    if not s or s in ('.', './', '.\\'):
        assert_no_reparse_segments(root)
        return root
    if '\x00' in s or ':' in s or s.startswith(('/', '\\')):
        raise SecurityError('Absolute path, drive prefix, or NTFS ADS rejected in relative path')
    parts = [p for p in re.split(r'[\\/]+', s) if p]
    if not parts:
        return root
    for seg in parts:
        if seg in ('.', '..'):
            raise SecurityError('Directory traversal segment rejected')
        stem = seg.split('.')[0].upper()
        if stem in RESERVED_WIN_NAMES:
            raise SecurityError(f'Reserved Windows device name rejected: {seg}')
        if seg.lower() in SENSITIVE_DIR_NAMES:
            raise SecurityError(f'Sensitive dot-directory rejected: {seg}')
    cur = root
    assert_no_reparse_segments(root)
    for idx, seg in enumerate(parts):
        cur = cur / seg
        is_last = idx == len(parts) - 1
        attrs = _kernel32.GetFileAttributesW(str(cur))
        if attrs == INVALID_FILE_ATTRIBUTES:
            if allow_missing_leaf and is_last:
                break
            raise SecurityError(f'Path does not exist: {rel}')
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise SecurityError('Reparse point inside project rejected')
    if not is_within(cur, root):
        raise SecurityError('Resolved path escaped authorized root')
    return cur


def sanitize_worker_env(task_temp: Path, *, include_user_profile: bool = False) -> dict[str, str]:
    """Build a minimal environment stripped of peer bridge vars, secrets, and foreign temp dirs."""
    keep_exact = {
        'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'OS',
        'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'PROCESSOR_IDENTIFIER',
        'PROCESSOR_LEVEL', 'PROCESSOR_REVISION', 'SYSTEMDRIVE',
        'APPDATA', 'LOCALAPPDATA', 'USERDOMAIN', 'USERNAME', 'COMPUTERNAME',
    }
    if include_user_profile:
        keep_exact.update({'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH'})
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku in keep_exact:
            env[k] = v
    # Minimal PATH: Python dir + Windows System32 (avoid user-writable arbitrary PATH hijacks if possible)
    sysroot = os.environ.get('SystemRoot', r'C:\Windows')
    py_dir = str(Path(sys.executable).resolve().parent)
    path_parts = [p for p in [py_dir, str(Path(sysroot) / 'System32'), sysroot] if p]
    env['PATH'] = ';'.join(path_parts)
    env['TMP'] = str(task_temp)
    env['TEMP'] = str(task_temp)
    env['CODEX_AGY_BRIDGE_CHILD'] = '1'
    env['BRIDGE_NESTED_WORKER'] = '1'
    env['PYTHONUTF8'] = '1'
    return env
