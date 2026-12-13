from logging.config import fileConfig
import os

from dotenv import load_dotenv
from sqlalchemy import engine_from_config
from sqlalchemy import pool
from app.models.organization import Organization
from app.core.database import Base
from app.models.event import Event
from alembic import context
from app.models.user import User
from app.models.audit_log import AuditLog
from app.models.alert import Alert
from app.models.investigation_note import InvestigationNote
from app.models.detection_rule import DetectionRule
from app.models.integration_credential import IntegrationCredential
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.models.integration_config import IntegrationConfig
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from app.models.response_policy import ResponsePolicy
from app.models.data_source import DataSource
from app.models.agent_command import AgentCommand  # noqa: F401
from app.models.playbook import Playbook, PlaybookRun  # noqa: F401
from app.models.notification import (  # noqa: F401
    NotificationDelivery,
    NotificationRecipient,
)
from app.models.account_token import AccountToken  # noqa: F401
from app.models.login_attempt import LoginAttempt
target_metadata = Base.metadata

load_dotenv()
# this is the Alembic Config object, which provides
# access to the values within the .ini file in use.
config = context.config

from app.core import secret_store  # noqa: E402

database_url = secret_store.database_url()

# The .ini parser treats "%" specially, and a URL-quoted password can hold one.
config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# for 'autogenerate' support
# from myapp import mymodel
# target_metadata = mymodel.Base.metadata
target_metadata = Base.metadata

# other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.

    """
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
