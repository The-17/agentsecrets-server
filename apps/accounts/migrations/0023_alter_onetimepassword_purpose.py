from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0022_oauthbrowserhandoff")]

    operations = [
        migrations.AlterField(
            model_name="onetimepassword",
            name="purpose",
            field=models.CharField(
                choices=[
                    ("verify_email", "Verify Email"),
                    ("email_change", "Email Change"),
                    ("reactivate", "Reactivate Account"),
                ],
                default="email_change",
                max_length=32,
            ),
        ),
    ]
