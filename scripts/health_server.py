from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import sys
from typing import Any, Callable, Mapping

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


def resolve_token(
    *,
    token: str | None = None,
    token_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve an optional bearer token from CLI args, a file, or environment."""
    if token is not None and token_file is not None:
        raise ValueError("configure either --token or --token-file, not both")
    if token is not None:
        value = str(token).strip()
        if not value:
            raise ValueError("health bearer token must not be empty")
        return _validate_token(value)
    if token_file is not None:
        path = Path(token_file)
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"cannot read token file: {exc}") from exc
        if not value:
            raise ValueError("health bearer token file is empty")
        return _validate_token(value)
    source = os.environ if environ is None else environ
    raw = source.get("DIODEGUARD_HEALTH_TOKEN")
    if raw is None:
        return None
    value = str(raw).strip()
    if not value:
        return None
    return _validate_token(value)


def _validate_token(value: str) -> str:
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(
            "health bearer token must not contain whitespace or control characters"
        )
    return value


def build_ssl_context(cert_file: str | Path, key_file: str | Path) -> ssl.SSLContext:
    """Build a TLS server context from user-supplied local certificate files."""
    cert_path = Path(cert_file)
    key_path = Path(key_file)
    if not cert_path.is_file():
        raise ValueError(f"TLS certificate file does not exist: {cert_path}")
    if not key_path.is_file():
        raise ValueError(f"TLS key file does not exist: {key_path}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"cannot load TLS certificate/key: {exc}") from exc
    return context


def _make_handler(
    snapshot_loader: Callable[[], dict[str, Any]],
    *,
    token: str | None = None,
) -> type[BaseHTTPRequestHandler]:
    token_bytes = token.encode("utf-8") if token is not None else None

    class ReadOnlyHealthHandler(BaseHTTPRequestHandler):
        server_version = "DiodeGuardHealth/1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _authorized(self) -> bool:
            if token_bytes is None:
                return True
            header = self.headers.get("Authorization")
            if not header:
                return False
            parts = header.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return False
            supplied_text = parts[1].strip()
            if not supplied_text:
                return False
            try:
                supplied = supplied_text.encode("utf-8")
            except UnicodeEncodeError:
                return False
            return hmac.compare_digest(supplied, token_bytes)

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
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def _send_unauthorized(self, *, send_body: bool) -> None:
            self._send_json(
                401,
                {"error": "unauthorized", "auth": "bearer"},
                send_body=send_body,
                extra_headers={"WWW-Authenticate": 'Bearer realm="diodeguard"'},
            )

        def _dispatch(self, send_body: bool) -> None:
            if not self._authorized():
                self._send_unauthorized(send_body=send_body)
                return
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
            # Drain a bounded request body so clients receive the response
            # cleanly instead of seeing a reset connection on close.
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if 0 < length <= 1_048_576:
                self.rfile.read(length)
            elif length > 1_048_576:
                self.close_connection = True
            if not self._authorized():
                self._send_unauthorized(send_body=True)
                return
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
        *,
        token: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.snapshot_loader = snapshot_loader
        self.token = token
        self.ssl_context = ssl_context
        self.scheme = "https" if ssl_context is not None else "http"
        self.token_required = token is not None
        super().__init__(
            server_address,
            _make_handler(snapshot_loader, token=token),
        )

    def process_request_thread(
        self,
        request: Any,
        client_address: tuple[str, int],
    ) -> None:
        if self.ssl_context is not None:
            try:
                request = self.ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
        super().process_request_thread(request, client_address)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    checkpoint: str | None = None,
    state_path: str | None = None,
    snapshot_loader: Callable[[], dict[str, Any]] | None = None,
    token: str | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> ReadOnlyHealthServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError("health server only binds loopback hosts")
    normalized_token: str | None = None
    if token is not None:
        if not isinstance(token, str):
            raise ValueError("health bearer token must be a string")
        normalized_token = _validate_token(token.strip())
        if not normalized_token:
            raise ValueError("health bearer token must not be empty")
    loader = snapshot_loader or build_snapshot_loader(
        checkpoint=checkpoint, state_path=state_path
    )
    return ReadOnlyHealthServer(
        (host, int(port)),
        loader,
        token=normalized_token,
        ssl_context=ssl_context,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only loopback health/metrics endpoint for DiodeGuard"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--checkpoint", default=None, help="pipeline checkpoint JSON path")
    parser.add_argument("--state", default=None, help="health state JSON path written by a worker")
    parser.add_argument("--token", default=None, help="optional bearer auth token")
    parser.add_argument("--token-file", default=None, help="file containing bearer auth token")
    parser.add_argument("--tls-cert", default=None, help="user-supplied TLS certificate PEM path")
    parser.add_argument("--tls-key", default=None, help="user-supplied TLS private key PEM path")
    args = parser.parse_args()
    if args.host not in LOOPBACK_HOSTS:
        parser.error("health server only binds loopback hosts (127.0.0.1, localhost, ::1)")
    try:
        token = resolve_token(token=args.token, token_file=args.token_file)
    except ValueError as exc:
        parser.error(str(exc))
    ssl_context: ssl.SSLContext | None = None
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key must be provided together")
    if args.tls_cert and args.tls_key:
        try:
            ssl_context = build_ssl_context(args.tls_cert, args.tls_key)
        except ValueError as exc:
            parser.error(str(exc))
    try:
        server = create_server(
            args.host,
            args.port,
            checkpoint=args.checkpoint,
            state_path=args.state,
            token=token,
            ssl_context=ssl_context,
        )
    except ValueError as exc:
        parser.error(str(exc))
    display_host = f"[{args.host}]" if ":" in args.host else args.host
    print(
        json.dumps({
            "listening": f"{server.scheme}://{display_host}:{server.server_address[1]}",
            "scheme": server.scheme,
            "endpoints": ["/health", "/metrics"],
            "methods": ["GET", "HEAD"],
            "read_only": True,
            "auth_required": server.token_required,
            "tls": ssl_context is not None,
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
