#!/usr/bin/env python3
"""Read-only loopback FastAPI server for DiodeGuard v2 React SOC console.

Binds strictly to 127.0.0.1. Zero outbound calls, zero inline blocking, zero
payload decryption/storage. Lives outside ``diodeguard/`` so core safety
AST guarantees stay untouched.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import sys
from typing import Any

from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.state import DiodeGuardAPIState
from diodeguard.safety import safety_summary

WEB_DIST = ROOT / "web" / "dist"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB


class TriageRequest(BaseModel):
    alert_id: str = Field(..., min_length=1)
    label: str = Field(..., pattern="^(open|ack|acknowledged|false_positive|escalated)$")
    note: str = Field(default="", max_length=500)


class AllowlistMuteRequest(BaseModel):
    kind: str = Field(..., pattern="^(cidr|domain|port|ja4)$")
    value: str = Field(..., min_length=1, max_length=256)
    threat_class: str | None = Field(default=None, max_length=64)
    note: str = Field(default="", max_length=300)


class SourceSelectRequest(BaseModel):
    source_id: str = Field(..., min_length=1)
    custom_path: str | None = None


class ProfileSelectRequest(BaseModel):
    profile: str = Field(..., pattern="^(standard|balanced_live|public_high_noise)$")


class PresetToggleRequest(BaseModel):
    enabled: bool


class ReplayControlRequest(BaseModel):
    action: str = Field(..., pattern="^(play|pause|reset|step|finish|load_latest_spool|set_speed)$")
    step_size: int = Field(default=8, ge=1, le=500)


class LLMConfigRequest(BaseModel):
    enabled: bool = False
    provider: str = Field(default="ollama", max_length=32)
    base_url: str = Field(default="", max_length=512)
    model: str = Field(default="", max_length=128)
    api_key: str | None = Field(default=None, max_length=512)
    clear_key: bool = False
    timeout: float = Field(default=15.0, ge=2.0, le=60.0)


def create_app() -> FastAPI:
    dg_state = DiodeGuardAPIState()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if hasattr(dg_state, "live"):
            dg_state.live.stop()

    app = FastAPI(
        title="DiodeGuard Passive SOC API",
        version="2.5.2",
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.dg = dg_state

    _ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

    @app.middleware("http")
    async def loopback_security_middleware(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            if origin:
                host = (urlparse(origin).hostname or "").lower()
                if host not in _ALLOWED_LOOPBACK_HOSTS:
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Cross-origin state-mutating request rejected"},
                    )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
        )
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        ov = app.state.dg.get_overview()
        return {
            "status": "ok",
            "bind": "127.0.0.1",
            "mode": ov["source"]["mode"],
            "source": ov["source"]["label"],
            "sensors": ov["sensors"],
            "safety": {
                "passive_only": True,
                "no_decryption": True,
                "no_inline_enforcement": True,
            },
        }

    @app.get("/api/safety")
    def api_safety() -> dict[str, Any]:
        return {
            **safety_summary(),
            "bind_host": "127.0.0.1",
            "api_outside_core": True,
            "payload_bytes_stored": 0,
        }

    @app.get("/api/overview")
    def api_overview(
        time_window: str = Query(default="all"),
        multi_sensor_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        return app.state.dg.get_overview(
            time_window=time_window,
            multi_sensor_only=multi_sensor_only,
        )

    @app.get("/api/incidents")
    def api_incidents(
        tab: str = Query(default="all"),
        severity: str | None = Query(default=None),
        threat_class: str | None = Query(default=None),
        multi_sensor_only: bool = Query(default=False),
        time_window: str = Query(default="all"),
        search: str = Query(default=""),
    ) -> dict[str, Any]:
        return app.state.dg.get_incidents(
            tab=tab,
            severity=severity,
            threat_class=threat_class,
            multi_sensor_only=multi_sensor_only,
            time_window=time_window,
            search=search,
        )

    @app.get("/api/alerts")
    def api_alerts(
        severity: str | None = Query(default=None),
        threat_class: str | None = Query(default=None),
        multi_sensor_only: bool = Query(default=False),
        time_window: str = Query(default="all"),
        search: str = Query(default=""),
    ) -> dict[str, Any]:
        return app.state.dg.get_alerts(
            severity=severity,
            threat_class=threat_class,
            multi_sensor_only=multi_sensor_only,
            time_window=time_window,
            search=search,
        )

    @app.get("/api/alerts/export/jsonl")
    def api_alerts_export_jsonl(
        severity: str | None = Query(default=None),
        threat_class: str | None = Query(default=None),
        multi_sensor_only: bool = Query(default=False),
        time_window: str = Query(default="all"),
        search: str = Query(default=""),
    ) -> PlainTextResponse:
        res = app.state.dg.get_alerts(
            severity=severity,
            threat_class=threat_class,
            multi_sensor_only=multi_sensor_only,
            time_window=time_window,
            search=search,
        )
        lines = [json.dumps(a, sort_keys=True, default=str) for a in res["alerts"]]
        body = "\n".join(lines) + ("\n" if lines else "")
        try:
            exports_dir = ROOT / "var" / "exports"
            exports_dir.mkdir(parents=True, exist_ok=True)
            (exports_dir / "diodeguard_alerts_filtered.jsonl").write_text(body, encoding="utf-8")
        except OSError:
            pass
        return PlainTextResponse(
            content=body,
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": 'attachment; filename="diodeguard_alerts_filtered.jsonl"',
                "X-DiodeGuard-Metadata-Only": "true",
            },
        )

    @app.get("/api/alerts/{alert_id:path}")
    def api_alert_detail(alert_id: str) -> dict[str, Any]:
        try:
            return app.state.dg.get_alert_detail(alert_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/allowlist")
    def api_allowlist() -> dict[str, Any]:
        return app.state.dg.get_allowlist()

    @app.post("/api/allowlist/preset/public-wifi")
    def api_allowlist_public_wifi(req: PresetToggleRequest) -> dict[str, Any]:
        res = app.state.dg.toggle_public_wifi_preset(req.enabled)
        return {**res, "overview": app.state.dg.get_overview()}

    @app.post("/api/profile/select")
    def api_profile_select(req: ProfileSelectRequest) -> dict[str, Any]:
        try:
            res = app.state.dg.set_detection_profile(req.profile)
            return {**res, "overview": app.state.dg.get_overview()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/allowlist/mute")
    def api_allowlist_mute(req: AllowlistMuteRequest) -> dict[str, Any]:
        try:
            return app.state.dg.mute_pattern(
                kind=req.kind,
                value=req.value,
                threat_class=req.threat_class,
                note=req.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/allowlist/{rule_id}")
    def api_allowlist_delete(rule_id: str) -> dict[str, Any]:
        try:
            return app.state.dg.delete_allowlist_rule(rule_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/traffic")
    def api_traffic(
        display_filter: str = Query(default=""),
        filter_alias: str | None = Query(default=None, alias="filter"),
        mode: str = Query(default="packets"),
        validate_only: bool = Query(default=False),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> dict[str, Any]:
        expr = filter_alias if filter_alias is not None else display_filter
        return app.state.dg.get_traffic(
            display_filter=expr,
            mode=mode,
            limit=limit,
            validate_only=validate_only,
        )

    @app.get("/api/traffic/flow/{flow_key:path}")
    def api_traffic_flow(flow_key: str) -> dict[str, Any]:
        return app.state.dg.get_flow_stream(flow_key)

    @app.get("/api/ml")
    def api_ml() -> dict[str, Any]:
        return app.state.dg.get_ml()

    @app.post("/api/ml/score")
    def api_ml_score() -> dict[str, Any]:
        try:
            return app.state.dg.score_current_capture()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/benchmark")
    def api_benchmark() -> dict[str, Any]:
        return app.state.dg.get_benchmark()

    @app.get("/api/storage")
    def api_storage() -> dict[str, Any]:
        return app.state.dg.get_storage_layout()

    @app.get("/api/mitigation/pack/{fmt}")
    def api_mitigation_pack(fmt: str) -> PlainTextResponse:
        try:
            content, filename, media_type = app.state.dg.get_mitigation_pack(fmt)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        header = (
            "# DiodeGuard Advisory-Only Rule Pack\n"
            "# advisory_only: true | executed: false | review before applying outside diode\n\n"
        )
        return PlainTextResponse(
            content=header + content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-DiodeGuard-Advisory-Only": "true",
                "X-DiodeGuard-Executed": "false",
            },
        )

    @app.post("/api/triage")
    def api_triage(req: TriageRequest) -> dict[str, Any]:
        try:
            return app.state.dg.record_triage(
                alert_id=req.alert_id,
                label=req.label,
                note=req.note,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/source/select")
    def api_source_select(req: SourceSelectRequest) -> dict[str, Any]:
        try:
            chosen = app.state.dg.select_source(req.source_id, custom_path=req.custom_path)
            return {"ok": True, "source": chosen, "overview": app.state.dg.get_overview()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/source/upload")
    async def api_source_upload(file: UploadFile = File(...)) -> dict[str, Any]:
        raw = await file.read()
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Capture exceeds 100 MiB local upload cap.")
        try:
            chosen = app.state.dg.stage_upload(raw, file.filename or "upload.pcap")
            return {"ok": True, "source": chosen, "overview": app.state.dg.get_overview()}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/replay/control")
    def api_replay_control(req: ReplayControlRequest) -> dict[str, Any]:
        try:
            status = app.state.dg.replay_control(req.action, step_size=req.step_size)
            return {"ok": True, **status}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ---- Optional advisory LLM Copilot config (strictly OUTSIDE diodeguard/) ----
    @app.get("/api/llm/config")
    def api_llm_config_get() -> dict[str, Any]:
        from api.copilot_client import load_llm_config, mask_llm_config
        return mask_llm_config(load_llm_config())

    @app.post("/api/llm/config")
    def api_llm_config_save(req: LLMConfigRequest) -> dict[str, Any]:
        from api.copilot_client import save_llm_config
        try:
            saved = save_llm_config(
                enabled=req.enabled,
                provider=req.provider,
                base_url=req.base_url,
                model=req.model,
                api_key=req.api_key,
                clear_key=req.clear_key,
                timeout=req.timeout,
            )
            return {"ok": True, **saved}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/llm/config")
    def api_llm_config_delete() -> dict[str, Any]:
        from api.copilot_client import clear_llm_config
        return {"ok": True, **clear_llm_config()}

    @app.post("/api/llm/test")
    def api_llm_config_test() -> dict[str, Any]:
        from api.copilot_client import test_llm_connection
        try:
            return test_llm_connection()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/stream")
    async def api_stream(
        time_window: str = Query(default="all"),
        multi_sensor_only: bool = Query(default=False),
    ) -> StreamingResponse:
        async def event_gen():
            while True:
                def _tick_and_overview() -> dict[str, Any]:
                    app.state.dg.tick_if_running()
                    return app.state.dg.get_overview(
                        time_window=time_window,
                        multi_sensor_only=multi_sensor_only,
                    )

                # Keep the asyncio loop free for health/alerts/traffic while the
                # overview is assembled (SSE latency must not stall other routes).
                payload = await asyncio.to_thread(_tick_and_overview)
                yield f"data: {json.dumps(payload, default=str)}\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    # Serve built React SOC bundle from web/dist/ when present.
    if WEB_DIST.is_dir():
        assets_dir = WEB_DIST / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            candidate = (WEB_DIST / full_path).resolve()
            try:
                candidate.relative_to(WEB_DIST.resolve())
                if candidate.is_file():
                    return FileResponse(str(candidate))
            except ValueError:
                pass
            index = WEB_DIST / "index.html"
            if index.is_file():
                return FileResponse(str(index))
            return JSONResponse(status_code=404, content={"detail": "web/dist/index.html not built"})

    return app


app = create_app()


def main(argv: list[str] | None = None) -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="Run DiodeGuard FastAPI read-only loopback server.")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost"):
        raise SystemExit("REFUSED: DiodeGuard API binds strictly to loopback (127.0.0.1) only.")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="info")


if __name__ == "__main__":
    main()
