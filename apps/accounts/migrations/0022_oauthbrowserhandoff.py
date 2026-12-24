import uuid

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0021_user_avatar_url")]
    operations = [
        migrations.CreateModel(
            name="OAuthBrowserHandoff",
            fields=[
                ("id", models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False, serialize=False)),
                ("browser_hash", models.CharField(max_length=64)),
                ("params", models.JSONField()),
                ("expires_at", models.DateTimeField(db_index=True)),
                ("used_at", models.DateTimeField(null=True)),
            ],
        ),
    ]
