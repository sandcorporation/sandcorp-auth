"""The old "allows members" mark leaves the model (#237, spec #233, deploy C). Django's state
only: the column stays in the database, because the previous release's containers run beside this
one and still read it, and this release inserts without it (database default, 0024). Deploy D
drops the column."""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0025_member_decision_help_texts"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RemoveField(model_name="client", name="allows_members"),
            ],
            database_operations=[],
        ),
    ]
