from alembic import context
from sqlalchemy import create_engine

import app.models  # noqa: F401
from app.core.config import get_settings
from app.core.db import Base

settings = get_settings()
url = (settings.migration_database_url or settings.database_url).get_secret_value()


def run() -> None:
    with create_engine(url).connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


run()
