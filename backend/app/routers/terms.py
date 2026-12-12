"""POST /v1/terms/accept: the welcome page's terms tick, recorded as a terms acceptance (#549).

welcome.html's box reads "I agree to the Terms of Service and Privacy Policy". Ticking it used to post a Functional
cookie consent (`/v1/consent`, `functional: true`): a cookie choice the visitor never made, on a row with no account
and no terms version, so it proved neither. This records what the tick means: which workspace accepted, the versions
of the two documents this deployment serves, and when.

The workspace is the one the API key names. The page holds the key signup just issued (shown once) and sends it as
`Authorization: Bearer`, so `require_org_unstamped` decides the workspace and nothing in a request body can. That path never
meets the dashboard lock, which matters here: every new workspace is locked until it buys a plan or staff open it. The
versions and the source are the server's, and the request body is not read at all. Nothing about the person or the
device is stored.

L43 (#584) · a Google sign-up writes the same record, source `google`, with these versions, in the transaction that
creates its workspace (`auth_google._provision_google_org`), after its page's terms box was ticked. L44 (#639) · both
write through `record_acceptance` below, the one place the rule and the versions are read.

ONE ROW PER WORKSPACE PER PAIR OF VERSIONS. The first acceptance of a pair is the evidence; a later tick of the same
pair answers 200 and writes nothing, so a key holder looping on this route cannot grow the table. A new version of
either document is a new row.

THE VERSIONS SHIP WITH THE PAGES. `tests/test_terms_versions.py` fails until a version bump on terms.html or
privacy.html moves the constant below in the same commit, so the deploy that serves a new page also changes backend
code: rebuild the API image with it, or the records name the version before.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..auth import require_org_unstamped
from ..db import get_db
from ..models import Organization, TermsAcceptance
from .logs import limiter          # the app's single Limiter; its key is the verified key's row (the org on legacy)

router = APIRouter()

#: The two documents the welcome page's tick names, at the versions the site serves. The backend's image does not
#: carry the sale pages, so these are constants, and tests/test_terms_versions.py holds them to terms.html and
#: privacy.html: a version bump there fails until these move with it.
TERMS_VERSION = "2.8"
PRIVACY_VERSION = "3.24"
SOURCE = "welcome"


def record_acceptance(db: Session, org_id: uuid.UUID, source: str) -> bool:
    """L44 · #639 · write a workspace's acceptance of the two documents at the versions served now, and say whether
    this call wrote it. One row per workspace per pair of versions: a later acceptance of the same pair writes nothing
    (`uq_terms_acceptance_versions`). The versions are read here, at the call, never copied at import. The table is
    FORCE-RLS (posture A): the caller's transaction is scoped to `org_id` already."""
    return db.execute(
        insert(TermsAcceptance)
        .values(org_id=org_id, terms_version=TERMS_VERSION, privacy_version=PRIVACY_VERSION, source=source)
        .on_conflict_do_nothing(constraint="uq_terms_acceptance_versions")
        .returning(TermsAcceptance.id)
    ).first() is not None


@router.post("/v1/terms/accept", status_code=201)
@limiter.limit("10/minute")
def accept_terms(request: Request, response: Response, org: Organization = Depends(require_org_unstamped),
                 db: Session = Depends(get_db)):
    # Not a use of the key, so the dependency never stamps `last_used_at` (#584); a pepper re-hash is still kept.
    written = record_acceptance(db, org.id, SOURCE)
    db.commit()
    if not written:
        response.status_code = 200
    return {"status": "recorded" if written else "already_recorded",
            "terms_version": TERMS_VERSION, "privacy_version": PRIVACY_VERSION}
