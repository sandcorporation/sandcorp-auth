"""An active confidential or public client the administrator registered has a site resource
(#245, spec #233 「반드시 잇기」, deploy D): the database refuses one without. The constraint
only: no row is changed, and a row that breaks it stops this migration (MySQL adds a CHECK in
one atomic statement), with `allows_members` still there — 0029 drops it after this one.
"""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0027_site_resource_help_text"),
    ]

    operations = [
        migrations.AddConstraint(
            model_name="client",
            constraint=models.CheckConstraint(
                condition=models.Q(
                    ("site_resource__isnull", False),
                    models.Q(
                        ("active", True),
                        ("kind__in", ["confidential", "public"]),
                        ("registered_via", "admin"),
                        _negated=True,
                    ),
                    _connector="OR",
                ),
                name="oauth_client_active_admin_has_site",
            ),
        ),
    ]
