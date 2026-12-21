#!/usr/bin/env python3
"""Read-only loopback FastAPI server for DiodeGuard v2 React SOC console.

Binds strictly to 127.0.0.1. Zero outbound calls, zero inline blocking, zero
payload decryption/storage. Lives outside ``diodeguard/`` so core safety
AST guarantees stay untouched.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import sys
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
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


class TriageRequest(BaseModel):
    alert_id: str = Field(..., min_length=1)
    label: str = Field(..., pattern="^(open|acknowledged|false_positive|escalated)$")
    note: str = Field(default="", max_length=500)


class SourceSelectRequest(BaseModel):
    source_id: str = Field(..., min_length=1)
    custom_path: str | None = None


class ReplayControlRequest(BaseModel):
    action: str = Field(..., pattern="^(play|pause|reset|step|finish|load_latest_spool)$")
    step_size: int = Field(default=8, ge=1, le=500)


def create_app() -> FastAPI:
    app = FastAPI(
        title="DiodeGuard Passive SOC API",
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.dg = DiodeGuardAPIState()

    @app.on_event("shutdown")
    def _shutdown_live() -> None:
        if hasattr(app.state.dg, "live"):
            app.state.dg.live.stop()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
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

    @app.get("/api/traffic")
    def api_traffic(
        display_filter: str = Query(default=""),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> dict[str, Any]:
        return app.state.dg.get_traffic(display_filter=display_filter, limit=limit)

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
        if len(raw) > 50 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Capture exceeds 50 MB local upload cap.")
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

    @app.get("/api/stream")
    async def api_stream(
        time_window: str = Query(default="all"),
        multi_sensor_only: bool = Query(default=False),
    ) -> StreamingResponse:
        async def event_gen():
            while True:
                app.state.dg.tick_if_running()
                payload = app.state.dg.get_overview(
                    time_window=time_window,
                    multi_sensor_only=multi_sensor_only,
                )
                yield f"data: {json.dumps(payload, default=str)}\n\n"
                await asyncio.sleep(0.5)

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
