"""Example Django migration inspected offline via Python AST (no Django install needed)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("billing", "0004_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="invoice",
            name="tax_region",
            field=models.CharField(max_length=32),
        ),
        migrations.AddIndex(
            model_name="invoice",
            index=models.Index(fields=["tax_region"], name="idx_invoice_tax_region"),
        ),
        migrations.RenameField(
            model_name="invoice",
            old_name="total_cents",
            new_name="grand_total_cents",
        ),
    ]
