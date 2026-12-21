"""Database session management for NetGuardian."""

import threading
from contextlib import contextmanager
from typing import Optional

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, scoped_session

from netguardian.config import get_config, Config


class DatabaseManager:
    """Thread-safe database manager with scoped sessions."""

    _instance: Optional["DatabaseManager"] = None
    _lock = threading.Lock()

    def __new__(cls, config: Optional[Config] = None) -> "DatabaseManager":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self, config: Optional[Config] = None):
        if self._initialized:
            return

        self.config = config or get_config()
        self._engine = None
        self._SessionLocal = None
        self._initialized = True

    def _get_engine(self):
        """Create and return the SQLAlchemy engine."""
        import os

        if self._engine is None:
            db_path = self.config.database.path
            # Create directory if it doesn't exist
            # os.path.dirname() returns "" for files in current directory
            db_dir = os.path.dirname(db_path)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)

            database_url = f"sqlite:///{db_path}"
            self._engine = create_engine(
                database_url,
                echo=self.config.database.echo_sql,
                connect_args={"check_same_thread": False}
            )

            # Enable foreign keys for SQLite
            @event.listens_for(self._engine, "connect")
            def set_sqlite_pragma(dbapi_connection, connection_record):
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        return self._engine

    def get_session_factory(self):
        """Get the session factory."""
        if self._SessionLocal is None:
            self._SessionLocal = sessionmaker(
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
                bind=self._get_engine()
            )
        return self._SessionLocal

    def get_scoped_session(self):
        """Get a thread-local scoped session."""
        if not hasattr(self, '_scoped_session'):
            factory = self.get_session_factory()
            self._scoped_session = scoped_session(factory)
        return self._scoped_session

    @contextmanager
    def session(self):
        """Context manager for database sessions."""
        session_factory = self.get_session_factory()
        session = session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def create_database(self) -> None:
        """Create all database tables."""
        from netguardian.database.models import Base

        engine = self._get_engine()
        Base.metadata.create_all(bind=engine)

    def drop_database(self) -> None:
        """Drop all database tables (for testing)."""
        from netguardian.database.models import Base

        engine = self._get_engine()
        Base.metadata.drop_all(bind=engine)

    def reset_database(self) -> None:
        """Reset the database by dropping and recreating all tables."""
        self.drop_database()
        self.create_database()

    def close(self) -> None:
        """Close all database connections and dispose the engine."""
        if hasattr(self, '_scoped_session') and self._scoped_session:
            self._scoped_session.remove()
            self._scoped_session = None

        if hasattr(self, '_SessionLocal') and self._SessionLocal:
            self._SessionLocal = None

        if self._engine is not None:
            self._engine.dispose()
            self._engine = None

        self._initialized = False


# Global database manager instance
_db_manager: Optional[DatabaseManager] = None
_db_lock = threading.Lock()


def get_database_manager(config: Optional[Config] = None) -> DatabaseManager:
    """Get the global database manager instance."""
    global _db_manager
    if _db_manager is None:
        with _db_lock:
            if _db_manager is None:
                _db_manager = DatabaseManager(config)
    return _db_manager


def init_database(config: Optional[Config] = None) -> None:
    """Initialize the database schema."""
    db_manager = get_database_manager(config)
    db_manager.create_database()


@contextmanager
def get_db_session():
    """Convenience context manager for database sessions."""
    db_manager = get_database_manager()
    with db_manager.session() as session:
        yield session


def reset_database() -> None:
    """Reset the database (useful for testing)."""
    db_manager = get_database_manager()
    db_manager.reset_database()


def clear_database_manager() -> None:
    """Clear the global database manager singleton for testing isolation."""
    global _db_manager
    with _db_lock:
        if _db_manager is not None:
            _db_manager.close()
        _db_manager = None
        DatabaseManager._instance = None