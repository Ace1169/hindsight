"""Add edited_at to memory_units (track user edits / curation corrections).

``edited_at`` is set whenever a user edits a memory's fields (text, context,
dates, fact_type) via curation. NULL means the memory has never been manually
modified; a non-NULL value answers "has the user ever changed this?" and gives
the time of the last edit (distinct from the generic ``updated_at``, which
background operations also bump). Added to the curation archive too so the
marker travels when a fact is invalidated.

Revision ID: e2a3b4c5d6f7
Revises: c9a1b2d3e4f5
Create Date: 2026-06-08
"""

from collections.abc import Sequence

from alembic import context, op

from hindsight_api.alembic._dialect import run_for_dialect

revision: str = "e2a3b4c5d6f7"
down_revision: str | Sequence[str] | None = "c9a1b2d3e4f5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _pg_schema_prefix() -> str:
    schema = context.config.get_main_option("target_schema")
    return f'"{schema}".' if schema else ""


def _pg_upgrade() -> None:
    schema = _pg_schema_prefix()
    op.execute(f"ALTER TABLE {schema}memory_units ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ")
    op.execute(f"ALTER TABLE {schema}invalidated_memory_units ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ")


def _pg_downgrade() -> None:
    schema = _pg_schema_prefix()
    op.execute(f"ALTER TABLE {schema}invalidated_memory_units DROP COLUMN IF EXISTS edited_at")
    op.execute(f"ALTER TABLE {schema}memory_units DROP COLUMN IF EXISTS edited_at")


def upgrade() -> None:
    # PG-only: Oracle gets the column from the baseline snapshot.
    run_for_dialect(pg=_pg_upgrade)


def downgrade() -> None:
    run_for_dialect(pg=_pg_downgrade)
