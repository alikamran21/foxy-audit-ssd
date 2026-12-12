"""Lane intern part B · internship applications in the staff console (foxy-extras `plans/sale-page-internships.md`,
section 5's B7 and B8, Amendment 1's D8, D11 b and A1.4 5).

Superadmin only, all three (D8): the list, each file's download, and a delete, which also needs the emailed step-up
code. Each download and each delete is written to the staff audit chain by the application's id alone, never a name
or a file name (the chain outlives the 6 months, as an email would).

GET    /admin/v1/internships                          newest first: every answer, each file's name as given, kind,
                                                      size and sha256 (never its bytes), when each one goes (6
                                                      calendar months after it came, as the worker's purge reads
                                                      it), and the stored files' total against the 200 MB ceiling
GET    /admin/v1/internships/{id}/files/{cv|letter}   the file as an attachment under Foxy's own name,
                                                      `internship-<the id's first 8 characters>-cv.pdf` (or
                                                      `-letter.docx`), from its checked kind: the applicant's name
                                                      never reaches a header. `nosniff`, `no-store`, and a
                                                      `sandbox` policy: never shown inline
DELETE /admin/v1/internships/{id}                     one application, by hand, with the step-up code"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from ..admin_audit import client_ip, record_admin_action
from ..auth import require_platform_role, require_step_up_dep
from ..db import get_db
from ..models import InternshipApplication, StaffUser
from .internships import STORED_CEILING_BYTES

router = APIRouter()

#: the newest this many are listed; the ceiling (200 MB, at least 40 bytes a file) keeps the table far below it
LIST_CAP = 1000
#: the period the worker's purge reads (usage.INTERNSHIP_APPLICATIONS_KEEP), said here as the console's "goes on"
KEEP_MONTHS = 6
_TYPES = {"pdf": "application/pdf",
          "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}

_LIST_SQL = text(f"""
    SELECT id, created_at, created_at + interval '{KEEP_MONTHS} months' AS delete_after, full_name, email, phone,
           university, degree_year, city, link, areas, cyber_side, marketing_roles, hours_per_week, mondays,
           join_from, cover_letter_text, cv_name, cv_kind, cv_size, cv_sha256, letter_name, letter_kind,
           letter_size, letter_sha256
      FROM internship_applications ORDER BY created_at DESC LIMIT :cap""")
_TOTAL_SQL = text("SELECT coalesce(sum(cv_size + coalesce(letter_size, 0)), 0) FROM internship_applications")


def _when(value) -> str | None:
    return value.isoformat() if value is not None else None


def _file(name, kind, size, sha256) -> dict | None:
    if kind is None:
        return None
    return {"name": name, "kind": kind, "size": size, "sha256": sha256}


@router.get("/v1/internships")
def list_applications(staff: StaffUser = Depends(require_platform_role("superadmin")),
                      db: Session = Depends(get_db)):
    rows = db.execute(_LIST_SQL, {"cap": LIST_CAP}).mappings().all()
    return {
        "applications": [{
            "id": str(r["id"]), "created_at": _when(r["created_at"]), "delete_after": _when(r["delete_after"]),
            "full_name": r["full_name"], "email": r["email"], "phone": r["phone"], "university": r["university"],
            "degree_year": r["degree_year"], "city": r["city"], "link": r["link"], "areas": list(r["areas"]),
            "cyber_side": r["cyber_side"], "marketing_roles": list(r["marketing_roles"]),
            "hours_per_week": r["hours_per_week"], "mondays": r["mondays"], "join_from": r["join_from"],
            "cover_letter_text": r["cover_letter_text"],
            "cv": _file(r["cv_name"], r["cv_kind"], r["cv_size"], r["cv_sha256"]),
            "letter": _file(r["letter_name"], r["letter_kind"], r["letter_size"], r["letter_sha256"]),
        } for r in rows],
        "stored_bytes": int(db.execute(_TOTAL_SQL).scalar_one()),
        "ceiling_bytes": STORED_CEILING_BYTES,
        "keep_months": KEEP_MONTHS,
        "cap": LIST_CAP,
    }


@router.get("/v1/internships/{application_id}/files/{which}")
def download_file(application_id: uuid.UUID, which: str, request: Request,
                  staff: StaffUser = Depends(require_platform_role("superadmin")),
                  db: Session = Depends(get_db)):
    if which not in ("cv", "letter"):
        raise HTTPException(status_code=404, detail="no such file")
    column = (InternshipApplication.cv_bytes, InternshipApplication.cv_kind) if which == "cv" else (
        InternshipApplication.letter_bytes, InternshipApplication.letter_kind)
    found = db.execute(select(*column).where(InternshipApplication.id == application_id)).first()
    if found is None or found[0] is None:
        raise HTTPException(status_code=404, detail="no such file")
    data, kind = bytes(found[0]), found[1]
    record_admin_action(db, staff, "internship.download", target_type="internship_application",
                        target_id=str(application_id), detail={"file": which}, ip=client_ip(request))
    db.commit()
    return Response(content=data, media_type=_TYPES[kind], headers={
        "Content-Disposition": f'attachment; filename="internship-{str(application_id)[:8]}-{which}.{kind}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "sandbox",
    })


@router.delete("/v1/internships/{application_id}", dependencies=[Depends(require_step_up_dep)])
def delete_application(application_id: uuid.UUID, request: Request,
                       staff: StaffUser = Depends(require_platform_role("superadmin")),
                       db: Session = Depends(get_db)):
    exists = db.execute(select(InternshipApplication.id).where(InternshipApplication.id == application_id)).first()
    if exists is None:
        raise HTTPException(status_code=404, detail="no such application")
    record_admin_action(db, staff, "internship.delete", target_type="internship_application",
                        target_id=str(application_id), ip=client_ip(request))
    db.execute(delete(InternshipApplication).where(InternshipApplication.id == application_id))
    db.commit()
    return {"status": "deleted"}
