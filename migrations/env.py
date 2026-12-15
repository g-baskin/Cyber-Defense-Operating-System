from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from cdos.persistence.schema import metadata

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = metadata


def migration_url() -> str:
    value = os.environ.get("CDOS_MIGRATOR_DATABASE_URL")
    if not value:
        raise RuntimeError("CDOS_MIGRATOR_DATABASE_URL is required")
    return value


def run_migrations_offline() -> None:
    raise RuntimeError("offline migration generation is not authorized for P0.9")


def run_migrations_online() -> None:
    engine = create_engine(migration_url(), poolclass=NullPool)
    with engine.connect() as connection:
        connection.execute(text("SET ROLE cdos_schema_owner"))
        connection.execute(text("SET search_path TO pg_catalog, public"))
        connection.commit()
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
