"""
UFW-WEB - FastAPI Application Entry Point
Imports and registers all routers, configures middleware, serves frontend.
"""

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles

from backend.routers.admin_router import router as admin_router
from backend.routers.aliases_router import router as aliases_router

# --- Import Routers ---
from backend.routers.auth_router import router as auth_router
from backend.routers.blocklists_router import router as blocklists_router
from backend.routers.compliance_router import router as compliance_router
from backend.routers.logs_router import router as logs_router
from backend.routers.ports_router import router as ports_router
from backend.routers.reload_router import router as reload_router
from backend.routers.schedules_router import router as schedules_router
from backend.routers.ufw_router import router as ufw_router
from backend.services.blocklists_service import start_blocklist_sync
from backend.services.database_service import (
    init_db,
    is_empty_uninitialized_data_dir,
    shutdown_db,
)
from backend.services.filesystem_service import init_dirs
from backend.services.log_parser_service import start_intrusion_monitor, start_log_parser
from backend.services.schedules_service import start_rule_scheduler
from backend.services.metrics_service import (
    is_metrics_enabled,
    read_cpu_usage,
    read_proc_io,
    record_request,
    register_known_routes,
)
from backend.services.recovery_guard import (
    has_unresolved_recovery_marker,
    recovery_state_lock,
)
from backend.services.system_diagnostics import collect_diagnostics

# --- File Whitelist (breaks CodeQL taint flow) ---
ALLOWED_FILES: dict[str, str] = {}
logger = logging.getLogger(__name__)


def _build_file_whitelist():
    """Build a whitelist of allowed static files at startup to break CodeQL taint flow.

    User input is used ONLY as a dictionary key lookup. The actual file paths
    originate from os.walk() at startup, never from composing user input into
    a path expression. This completely severs the taint chain.
    """
    base = "/app/static"
    if not os.path.exists(base):
        return
    real_base = os.path.realpath(base)
    for root, _dirs, files in os.walk(real_base):
        for fname in files:
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, real_base)
            ALLOWED_FILES[rel] = full


_build_file_whitelist()


async def inspect_recovery_state_on_startup():
    logger = logging.getLogger(__name__)
    async with recovery_state_lock():
        unresolved = has_unresolved_recovery_marker()

    if unresolved:
        logger.error(
            "Unresolved firewall recovery marker found; automatic recovery is disabled. "
            "Preserving marker and configuration; operator manual recovery is required."
        )
        return
    logger.info(
        "No unresolved recovery marker; automatic firewall recovery is disabled."
    )


_SETUP_ALLOWED_PATHS = {"/api/auth/setup-needed", "/api/auth/setup"}


def start_background_monitors(app: FastAPI) -> None:
    """Start log parser, intrusion monitor, and rule scheduler tasks once storage is validated."""
    if getattr(app.state, "parser_task", None) is None:
        app.state.parser_task = asyncio.create_task(start_log_parser())
    if getattr(app.state, "intrusion_task", None) is None:
        app.state.intrusion_task = asyncio.create_task(start_intrusion_monitor())
    if getattr(app.state, "scheduler_task", None) is None:
        app.state.scheduler_task = asyncio.create_task(start_rule_scheduler())
    if getattr(app.state, "blocklist_task", None) is None:
        app.state.blocklist_task = asyncio.create_task(start_blocklist_sync())


async def ensure_persistent_storage_validated(app: FastAPI) -> None:
    """Validate trusted storage before every request, including with lifespan off."""
    async with app.state.storage_validation_lock:
        app.state.storage_validated = False
        if not app.state.storage_initialized:
            if app.state.storage_initialization_attempted:
                raise RuntimeError(
                    "Persistent storage initialization previously failed"
                )
            # Never bind a newly appeared database after a failed initial check
            # in this process. An operator must inspect storage and restart it.
            app.state.storage_initialization_attempted = True
            init_dirs()
            init_db()
            # Keep the startup binding even if marker inspection fails: never
            # silently trust a replacement database later in this process.
            app.state.storage_initialized = True
            await inspect_recovery_state_on_startup()
        else:
            await revalidate_persistent_storage()
        app.state.storage_validated = True


async def revalidate_persistent_storage() -> None:
    """Check the startup-bound database and marker without rebinding storage."""
    async with recovery_state_lock():
        has_unresolved_recovery_marker()


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.storage_validated = False
    app.state.parser_task = None
    app.state.intrusion_task = None
    app.state.scheduler_task = None
    app.state.blocklist_task = None
    try:
        await ensure_persistent_storage_validated(app)
        diagnostics = collect_diagnostics()
        for hint in diagnostics["hints"]:
            logger.warning("UFW integration: %s", hint)
        start_background_monitors(app)
    except RuntimeError:
        if not is_empty_uninitialized_data_dir():
            raise
        logger.info(
            "Data directory is empty; awaiting initial storage and admin setup via HTTPS."
        )
    try:
        yield
    finally:
        # Clean up background tasks on shutdown
        for task_attr in ("parser_task", "intrusion_task", "scheduler_task", "blocklist_task"):
            task = getattr(app.state, task_attr, None)
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                setattr(app.state, task_attr, None)
        if getattr(app.state, "storage_initialized", False):
            shutdown_db()
        app.state.storage_validated = False


app = FastAPI(
    title="UFW-WEB API",
    description="Modern firewall management for Linux via Docker",
    version="2.11.0",
    lifespan=lifespan,
)
app.state.storage_validation_lock = asyncio.Lock()
app.state.storage_validated = False
app.state.storage_initialized = False
app.state.storage_initialization_attempted = False


@app.middleware("http")
async def validate_storage_before_serving(
    request: Request,
    call_next,
) -> Response:
    try:
        await ensure_persistent_storage_validated(request.app)
    except (HTTPException, OSError, RuntimeError) as exc:
        path = request.url.path
        allow_for_initial_setup = (
            not getattr(request.app.state, "storage_initialized", False)
            and (not path.startswith("/api/") or path in _SETUP_ALLOWED_PATHS)
            and is_empty_uninitialized_data_dir()
        )
        if not allow_for_initial_setup:
            logger.error("Persistent storage validation failed (%s).", type(exc).__name__)
            return JSONResponse(
                status_code=503,
                content={"detail": "Persistent recovery storage is unavailable"},
            )
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def validation_error_without_input(
    _request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    # Validation inputs can contain passwords, Telegram tokens, or other secrets.
    errors = [
        {key: value for key, value in error.items() if key != "input"}
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content=jsonable_encoder({"detail": errors}),
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'",
    )
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.middleware("http")
async def collect_api_metrics(request: Request, call_next) -> Response:
    if not is_metrics_enabled() or not request.url.path.startswith("/api/"):
        return await call_next(request)

    t0 = time.perf_counter()
    cpu0, child0, _ = read_cpu_usage()
    io0 = read_proc_io()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        cpu1, child1, _ = read_cpu_usage()
        io1 = read_proc_io()
        route = request.scope.get("route")
        route_path = getattr(route, "path", None)
        if not route_path:
            route_path = "/api/<unmatched>" if status_code == 404 else request.url.path
        record_request(
            method=request.method,
            path=route_path,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            cpu_ms=(cpu1 - cpu0) * 1000.0,
            children_cpu_ms=(child1 - child0) * 1000.0,
            rchar_delta=io1["rchar"] - io0["rchar"],
            wchar_delta=io1["wchar"] - io0["wchar"],
            read_bytes_delta=io1["read_bytes"] - io0["read_bytes"],
            write_bytes_delta=io1["write_bytes"] - io0["write_bytes"],
        )


# --- CORS Configuration ---
allowed_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept", "If-Match"],
    )


# --- Register Routers ---
@app.get("/api/health", tags=["Health"])
async def health_check():
    """Report validated storage health, not firewall mutation readiness."""
    return {"status": "ok"}


app.include_router(auth_router)
app.include_router(ufw_router)
app.include_router(ports_router)
app.include_router(logs_router)
app.include_router(admin_router)
app.include_router(aliases_router)
app.include_router(reload_router)
app.include_router(schedules_router)
app.include_router(blocklists_router)
app.include_router(compliance_router)

register_known_routes(
    [
        (method, route.path)
        for route in app.routes
        if isinstance(route, APIRoute) and route.path.startswith("/api/")
        for method in (route.methods or set())
        if method not in {"HEAD", "OPTIONS"}
    ]
    + [
        ("BG_TASK", "log_parser"),
        ("BG_TASK", "intrusion_monitor"),
        ("BG_TASK", "rule_scheduler"),
        ("BG_TASK", "blocklist_sync"),
    ]
)

# --- Static Files & SPA Fallback ---
if os.path.exists("/app/static"):
    if os.path.exists("/app/static/assets"):
        app.mount("/assets", StaticFiles(directory="/app/static/assets"), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404)

        # Strip leading slash to get relative path for whitelist lookup.
        # User input is used ONLY as a dict key — it never composes into
        # a file path expression, which completely breaks CodeQL taint flow.
        rel_path = full_path.lstrip("/")

        if rel_path in ALLOWED_FILES:
            return FileResponse(ALLOWED_FILES[rel_path])

        # SPA fallback: serve index.html for any unmatched route
        index_path = os.path.join("/app/static", "index.html")
        if os.path.isfile(index_path):
            return FileResponse(index_path)
        raise HTTPException(status_code=404, detail="Not found")
