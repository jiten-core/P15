from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any

from .config import RuntimeConfig
from .exporters import SUPPORTED_EXPORT_FORMATS

SERVICE_NAME = "diodeguard"


class ServiceError(RuntimeError):
    """Raised when a local service precondition or single-instance lock fails."""


class SingleInstanceLock:
    """Cross-process advisory lock for one local worker instance.

    Uses stdlib file locking only (``msvcrt`` on Windows, ``fcntl`` elsewhere).
    The lock is released automatically by the OS if the process exits. An
    in-process path registry also prevents a second handle in the same process
    from bypassing the OS lock.
    """

    _held_paths: set[str] = set()

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._handle: Any | None = None
        self._key = str(self.path.resolve())
        self.acquired = False

    def acquire(self) -> "SingleInstanceLock":
        if self.acquired:
            return self
        if self._key in self._held_paths:
            raise ServiceError(f"another DiodeGuard worker holds lock {self.path}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        try:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise ServiceError(
                f"another DiodeGuard worker holds lock {self.path}"
            ) from exc
        self._handle = handle
        self.acquired = True
        self._held_paths.add(self._key)
        return self

    def release(self) -> None:
        if not self.acquired or self._handle is None:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self._handle.seek(0)
                msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._handle.close()
            self._handle = None
            self.acquired = False
            self._held_paths.discard(self._key)

    def __enter__(self) -> "SingleInstanceLock":
        return self.acquire()

    def __exit__(self, *exc_info: Any) -> None:
        self.release()


def configure_logging(
    *,
    level: str = "INFO",
    log_path: str | Path | None = None,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> logging.Logger:
    """Configure the local ``diodeguard`` logger (rotating file or stderr)."""
    logger = logging.getLogger("diodeguard")
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:  # noqa: BLE001 - best-effort cleanup
            pass
    formatter = logging.Formatter(
        "%(asctime)sZ %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = time.gmtime
    if log_path:
        output = Path(log_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            output,
            maxBytes=max(1024, int(max_bytes)),
            backupCount=max(0, int(backup_count)),
            encoding="utf-8",
        )
    else:
        handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    return logger


def _nearest_existing(path: Path) -> Path:
    current = path
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def _writable(path: Path) -> tuple[bool, str]:
    if path.exists():
        if path.is_dir():
            return False, f"{path} is a directory where a file is required"
        ok = os.access(path, os.W_OK)
        return ok, ("ok" if ok else f"{path} is not writable")
    parent = _nearest_existing(path.parent)
    ok = os.access(parent, os.W_OK)
    return ok, ("ok" if ok else f"parent {parent} is not writable")


def _readable_dir(path: Path) -> tuple[bool, str]:
    if not path.exists():
        return False, f"{path} does not exist"
    if not path.is_dir():
        return False, f"{path} is not a directory"
    if not os.access(path, os.R_OK):
        return False, f"{path} is not readable"
    return True, "ok"


def preflight(
    config: RuntimeConfig,
    *,
    min_free_bytes: int | None = None,
) -> dict[str, Any]:
    """Check local service paths, permissions and free space without mutating state."""
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if config.spool_dir:
        ok, detail = _readable_dir(Path(config.spool_dir))
        add("spool_dir", ok, detail)
    if config.queue_path:
        ok, detail = _writable(Path(config.queue_path))
        add("queue_path", ok, detail)
    if not config.spool_dir and not config.queue_path:
        add("input_source", False, "configure spool_dir or queue_path")

    for name, value in (
        ("alerts_path", config.alerts_path),
        ("checkpoint_path", config.checkpoint_path),
        ("collector_checkpoint_path", config.collector_checkpoint_path),
        ("health_state_path", config.health_state_path),
        ("log_path", config.log_path),
        ("lock_path", config.lock_path),
        ("siem_export_path", config.siem_export_path),
    ):
        if not value:
            continue
        ok, detail = _writable(Path(value))
        add(name, ok, detail)

    if config.siem_export_path and config.siem_export_format not in SUPPORTED_EXPORT_FORMATS:
        add(
            "siem_export_format",
            False,
            f"unsupported format {config.siem_export_format!r}",
        )

    minimum = (
        int(config.min_free_bytes)
        if min_free_bytes is None else max(0, int(min_free_bytes))
    )
    if minimum > 0:
        usage_path = _nearest_existing(Path(config.alerts_path).parent)
        try:
            usage = shutil.disk_usage(usage_path)
            ok = usage.free >= minimum
            add(
                "disk_free",
                ok,
                f"{usage.free} bytes free at {usage_path}; minimum {minimum}",
            )
        except OSError as exc:
            add("disk_free", False, str(exc))

    if sys.version_info < (3, 10):
        warnings.append("Python 3.10+ is recommended")
    if config.health_state_path is None:
        warnings.append("health_state_path is not configured; health endpoint has no state")
    if config.lock_path is None:
        warnings.append("lock_path is not configured; single-instance protection is disabled")

    return {
        "ok": not errors,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
        "min_free_bytes": minimum,
        "service_name": SERVICE_NAME,
    }


def _systemd_arg(value: str | Path) -> str:
    text = str(value)
    if not any(char.isspace() or char == '"' for char in text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_systemd_unit(
    config: RuntimeConfig,
    config_path: str | Path,
    *,
    python_executable: str | None = None,
    working_directory: str | Path | None = None,
    service_name: str = SERVICE_NAME,
    user: str | None = None,
    group: str | None = None,
) -> str:
    """Render a hardened systemd unit; it does not install or start anything."""
    python = python_executable or sys.executable
    working = Path(working_directory or Path.cwd()).resolve()
    config_file = Path(config_path).resolve()
    script = working / "scripts" / "run_worker.py"
    write_paths: list[str] = []
    for value in (
        config.alerts_path,
        config.checkpoint_path,
        config.collector_checkpoint_path,
        config.health_state_path,
        config.queue_path,
        config.log_path,
        config.lock_path,
        config.siem_export_path,
    ):
        if value:
            parent = str(Path(value).resolve().parent)
            if parent not in write_paths:
                write_paths.append(parent)
    read_paths = [str(Path(config.spool_dir).resolve())] if config.spool_dir else []
    lines = [
        "[Unit]",
        f"Description=DiodeGuard passive metadata worker ({service_name})",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={_systemd_arg(working)}",
        (
            f"ExecStart={_systemd_arg(python)} {_systemd_arg(script)} "
            f"--config {_systemd_arg(config_file)} --forever"
        ),
        "Restart=on-failure",
        "RestartSec=5",
        "TimeoutStopSec=30",
        "KillSignal=SIGTERM",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "ProtectKernelTunables=true",
        "ProtectControlGroups=true",
        "UMask=0077",
        "StandardOutput=journal",
        "StandardError=journal",
    ]
    if user:
        lines.append(f"User={user}")
    if group:
        lines.append(f"Group={group}")
    if read_paths:
        lines.append("ReadOnlyPaths=" + " ".join(_systemd_arg(path) for path in read_paths))
    if write_paths:
        lines.append("ReadWritePaths=" + " ".join(_systemd_arg(path) for path in write_paths))
    lines.extend(["", "[Install]", "WantedBy=multi-user.target", ""])
    return "\n".join(lines)


def _ps_quote(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def render_windows_service_script(
    config: RuntimeConfig,
    config_path: str | Path,
    *,
    python_executable: str | None = None,
    working_directory: str | Path | None = None,
    service_name: str = SERVICE_NAME,
) -> str:
    """Render a PowerShell installer for a local Windows service (admin required)."""
    python = python_executable or sys.executable
    working = Path(working_directory or Path.cwd()).resolve()
    config_file = Path(config_path).resolve()
    script = working / "scripts" / "run_worker.py"
    name = service_name
    return f"""#Requires -RunAsAdministrator
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$serviceName = {_ps_quote(name)}
$python = {_ps_quote(python)}
$worker = {_ps_quote(script)}
$config = {_ps_quote(config_file)}
$working = {_ps_quote(working)}
$binary = ('"{{0}}" "{{1}}" --config "{{2}}" --forever' -f $python, $worker, $config)

New-Service -Name $serviceName `
  -BinaryPathName $binary `
  -DisplayName "DiodeGuard passive metadata worker" `
  -Description "Read-only DiodeGuard metadata detection worker" `
  -StartupType Automatic
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/10000/restart/30000
Start-Service -Name $serviceName
Get-Service -Name $serviceName
"""


__all__ = [
    "SERVICE_NAME",
    "ServiceError",
    "SingleInstanceLock",
    "configure_logging",
    "preflight",
    "render_systemd_unit",
    "render_windows_service_script",
]
