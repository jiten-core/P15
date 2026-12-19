from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.health import health_from_checkpoint, load_health_state

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def build_snapshot_loader(
    *,
    checkpoint: str | None = None,
    state_path: str | None = None,
) -> Callable[[], dict[str, Any]]:
    if checkpoint and state_path:
        raise ValueError("configure either --checkpoint or --state, not both")
    if checkpoint:
        return lambda: health_from_checkpoint(checkpoint)
    if state_path:
        return lambda: load_health_state(state_path)

    def no_state() -> dict[str, Any]:
        return {
            "service": "diodeguard",
            "status": "ok",
            "degraded": False,
            "note": "no checkpoint or state file configured",
        }

    return no_state


def _make_handler(snapshot_loader: Callable[[], dict[str, Any]]) -> type[BaseHTTPRequestHandler]:
    class ReadOnlyHealthHandler(BaseHTTPRequestHandler):
        server_version = "DiodeGuardHealth/1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any],
            *,
            send_body: bool = True,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def _dispatch(self, send_body: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                try:
                    snapshot = snapshot_loader()
                    self._send_json(200, snapshot, send_body=send_body)
                except Exception as exc:
                    self._send_json(
                        503,
                        {"service": "diodeguard", "status": "error", "degraded": True,
                         "error": f"health state unavailable: {exc}"},
                        send_body=send_body,
                    )
                return
            if path == "/metrics":
                try:
                    snapshot = snapshot_loader()
                    metrics = {
                        "service": "diodeguard",
                        "timestamp": snapshot.get("timestamp"),
                        "status": snapshot.get("status", "unknown"),
                        "pipeline": snapshot.get("pipeline"),
                        "queue": snapshot.get("queue"),
                        "collector": snapshot.get("collector"),
                    }
                    self._send_json(200, metrics, send_body=send_body)
                except Exception as exc:
                    self._send_json(
                        503,
                        {"service": "diodeguard", "status": "error",
                         "error": f"metrics state unavailable: {exc}"},
                        send_body=send_body,
                    )
                return
            self._send_json(
                404,
                {"error": "not found", "endpoints": ["/health", "/metrics"]},
                send_body=send_body,
            )

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch(send_body=True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._dispatch(send_body=False)

        def _method_not_allowed(self) -> None:
            # Drain a bounded request body so clients receive the 405 cleanly
            # instead of seeing a reset connection on close.
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if 0 < length <= 1_048_576:
                self.rfile.read(length)
            elif length > 1_048_576:
                self.close_connection = True
            self._send_json(
                405,
                {"error": "method not allowed", "allow": "GET, HEAD"},
                extra_headers={"Allow": "GET, HEAD"},
            )

        do_POST = _method_not_allowed  # type: ignore[assignment]
        do_PUT = _method_not_allowed  # type: ignore[assignment]
        do_PATCH = _method_not_allowed  # type: ignore[assignment]
        do_DELETE = _method_not_allowed  # type: ignore[assignment]
        do_OPTIONS = _method_not_allowed  # type: ignore[assignment]

    return ReadOnlyHealthHandler


class ReadOnlyHealthServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        snapshot_loader: Callable[[], dict[str, Any]],
    ):
        self.snapshot_loader = snapshot_loader
        super().__init__(server_address, _make_handler(snapshot_loader))


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    checkpoint: str | None = None,
    state_path: str | None = None,
    snapshot_loader: Callable[[], dict[str, Any]] | None = None,
) -> ReadOnlyHealthServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError("health server only binds loopback hosts")
    loader = snapshot_loader or build_snapshot_loader(
        checkpoint=checkpoint, state_path=state_path
    )
    return ReadOnlyHealthServer((host, int(port)), loader)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only loopback health/metrics endpoint for DiodeGuard"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--checkpoint", default=None, help="pipeline checkpoint JSON path")
    parser.add_argument("--state", default=None, help="health state JSON path written by a worker")
    args = parser.parse_args()
    if args.host not in LOOPBACK_HOSTS:
        parser.error("health server only binds loopback hosts (127.0.0.1, localhost, ::1)")
    try:
        server = create_server(
            args.host, args.port, checkpoint=args.checkpoint, state_path=args.state
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(
        json.dumps({
            "listening": f"http://{args.host}:{server.server_address[1]}",
            "endpoints": ["/health", "/metrics"],
            "methods": ["GET", "HEAD"],
            "read_only": True,
        }),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
