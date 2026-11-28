"""Store publisher threat context: summary, impact, CWE, CVSS vector, KEV action."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_threat_context"
down_revision: str | Sequence[str] | None = "0007_catalog_display_text"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ADVISORY = (
    ("summary", sa.Text(), True),
    ("impact", sa.Text(), True),
    ("cwes", sa.JSON(), False),
    ("cvss_vector", sa.String(length=256), True),
    ("exploited_in_wild", sa.Boolean(), True),
)
_ENRICHMENT = (
    ("kev_short_description", sa.Text(), True),
    ("kev_required_action", sa.Text(), True),
    ("kev_due_date", sa.Date(), True),
    ("cvss_vector", sa.String(length=256), True),
    ("cwes", sa.JSON(), False),
)


def upgrade() -> None:
    for table, columns in (("advisories", _ADVISORY), ("enrichments", _ENRICHMENT)):
        with op.batch_alter_table(table) as batch:
            for name, type_, nullable in columns:
                batch.add_column(
                    sa.Column(name, type_, nullable=nullable, server_default=None if nullable else "[]")
                )


def downgrade() -> None:
    for table, columns in (("advisories", _ADVISORY), ("enrichments", _ENRICHMENT)):
        with op.batch_alter_table(table) as batch:
            for name, _type, _nullable in columns:
                batch.drop_column(name)
