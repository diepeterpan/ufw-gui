"""UFW-WEB - Audit & Compliance Reporting Router (SuperAdmin only)."""

import os

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response

from backend.services import compliance_service, database_service
from backend.services.auth_service import get_current_user


def require_superadmin(user=Depends(get_current_user)):
    if user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="SuperAdmin access required.")
    return user


superadmin_dependency = Depends(require_superadmin)

router = APIRouter(prefix="/api", tags=["Compliance"])


@router.get("/compliance/report")
async def get_compliance_report(
    stale_days: int = Query(default=30, ge=1, le=365),
    _user=superadmin_dependency,
):
    return await compliance_service.build_compliance_snapshot(stale_days=stale_days)


@router.get("/compliance/reports")
async def list_archived_compliance_reports(_user=superadmin_dependency):
    return compliance_service.verify_report_archive()


@router.post("/compliance/reports/generate")
async def generate_compliance_report(
    request: Request,
    stale_days: int = Query(default=30, ge=1, le=365),
    user=superadmin_dependency,
):
    app_version = str(getattr(request.app, "version", "2.9.0"))
    record = await compliance_service.generate_and_archive_report(
        generated_by=str(user.get("username") or "superadmin"),
        app_version=app_version,
        stale_days=stale_days,
    )
    return {"report": record}


@router.get("/compliance/reports/{report_id}/download")
async def download_archived_compliance_report(
    report_id: str,
    _user=superadmin_dependency,
):
    rec = database_service.get_compliance_report(report_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Compliance report record not found.")
    fname = os.path.basename(str(rec.get("filename") or ""))
    fpath = os.path.join(compliance_service._reports_dir(), fname)
    if not fname or not os.path.isfile(fpath):
        raise HTTPException(status_code=404, detail="Archived PDF file is missing from disk.")
    with open(fpath, "rb") as fh:
        pdf_bytes = fh.read()
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.delete("/compliance/reports/{report_id}")
async def delete_archived_compliance_report(
    report_id: str,
    user=superadmin_dependency,
):
    rec = database_service.get_compliance_report(report_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Compliance report not found.")
    fname = os.path.basename(str(rec.get("filename") or ""))
    fpath = os.path.join(compliance_service._reports_dir(), fname)
    if fname and os.path.isfile(fpath):
        try:
            os.unlink(fpath)
        except OSError:
            pass
    database_service.delete_compliance_report(report_id)
    database_service.log_action(
        str(user.get("username") or "superadmin"),
        "DELETE_COMPLIANCE_REPORT",
        fname or report_id,
    )
    return {"deleted": True, "id": report_id}
