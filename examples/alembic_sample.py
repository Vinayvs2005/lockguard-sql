"""Example Alembic migration inspected offline via Python AST (no Alembic install needed)."""

from alembic import op
import sqlalchemy as sa


revision = "20261229_01"
down_revision = "20261201_00"


def upgrade() -> None:
    op.add_column("payments", sa.Column("provider_ref", sa.String(64), nullable=False))
    op.create_index("idx_payments_provider_ref", "payments", ["provider_ref"])
    op.alter_column("payments", "amount", type_=sa.Numeric(14, 4))
    op.execute("CREATE INDEX idx_payments_status ON payments (status);")


def downgrade() -> None:
    op.drop_index("idx_payments_provider_ref", table_name="payments")
    op.drop_column("payments", "provider_ref")
