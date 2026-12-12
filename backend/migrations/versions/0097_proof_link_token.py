"""L55 · organizations.public_proof_token: the Proof page's share link (foxy-extras
`plans/features-2027/f5-live-proof.md`, section 6.1, 1 and Amendment 3, 3 and 11)

A workspace's admin can share its Live proof results by link: `GET /proof/{token}` (a page) and
`GET /v1/proof/shared/{token}` (JSON) show the workspace's name and, per check, its result, when it ran and its
`evidence_hash`, never the evidence. The link has its own token, never the badge's (`public_badge_token`, 0027), so
revoking one leaves the other. Minted by `POST /v1/account/proof-link`, revoked by `DELETE` with step-up; NULL means
no link. Unique, so a token names one workspace.

`organizations` is an existing table: its RLS posture and the purge do not change, and no roster moves. The account
export leaves the token out, as it leaves the badge token out (a handle, not a fact about the workspace). Nullable with
no default, so the upgrade rewrites no row; a rollback to 0096 ends every shared link, which an admin mints again.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0097"
down_revision = "0096"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("organizations",
                  sa.Column("public_proof_token", sa.String(length=64), nullable=True))
    op.create_unique_constraint("uq_org_public_proof_token", "organizations", ["public_proof_token"])


def downgrade() -> None:
    op.drop_constraint("uq_org_public_proof_token", "organizations", type_="unique")
    op.drop_column("organizations", "public_proof_token")
