"""
UFW-WEB - Subprocess execution service
Handles all system command execution with argument validation
"""

import logging
import time
from subprocess import CalledProcessError, CompletedProcess, run

from fastapi import HTTPException

from backend.services.async_operations import run_to_thread_to_completion
from backend.services.metrics_service import record_subprocess
from backend.services.recovery_guard import (
    ensure_firewall_mutation_admitted,
    ensure_firewall_subprocess_admitted,
    mutation_lock_descriptors,
)
from backend.utils.validators import validate_args

logger = logging.getLogger(__name__)


async def _run_command(command: list[str]) -> CompletedProcess[str]:
    ensure_firewall_mutation_admitted()
    lock_descriptors = mutation_lock_descriptors()
    return await run_to_thread_to_completion(
        _run_with_final_recovery_check,
        command,
        lock_descriptors,
    )


def _run_with_final_recovery_check(
    command: list[str],
    lock_descriptors: tuple[int, int] | None,
) -> CompletedProcess[str]:
    pass_fds: tuple[int, ...] = ()
    if lock_descriptors is not None:
        directory_descriptor, database_descriptor = lock_descriptors
        ensure_firewall_subprocess_admitted(directory_descriptor, database_descriptor)
        pass_fds = (directory_descriptor,)
    return run(
        command,
        capture_output=True,
        text=True,
        check=True,
        pass_fds=pass_fds,
    )


async def run_ufw(*args) -> str:
    safe_args = validate_args(args)
    t0 = time.perf_counter()
    try:
        result = await _run_command(["ufw"] + safe_args)
        record_subprocess("ufw", (time.perf_counter() - t0) * 1000.0, failed=False)
        return result.stdout.strip()
    except CalledProcessError as exc:
        record_subprocess("ufw", (time.perf_counter() - t0) * 1000.0, failed=True)
        stderr_msg = (exc.stderr or "").strip()
        logger.warning(
            "UFW command failed (%s) with exit code %s: %s",
            " ".join(safe_args),
            exc.returncode,
            stderr_msg or "(no stderr)",
        )
        raise HTTPException(
            status_code=500,
            detail=(
                "UFW command failed. Check that the container has NET_ADMIN, runs "
                "with network_mode: host and has the host /etc/ufw mounted. "
                "See /api/diagnostics for details."
            ),
        ) from None
