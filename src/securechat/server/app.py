"""FastAPI application factory for the relay server."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from securechat import __version__
from securechat.server.auth import router as auth_router
from securechat.server.config import Settings
from securechat.server.db import connect, init_schema, schema_version
from securechat.server.keys import router as keys_router
from securechat.server.relay import ConnectionManager
from securechat.server.relay import router as relay_router
from securechat.server.security import PasswordService


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. The database is opened at startup and closed at shutdown."""
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        conn = connect(settings.db_path)
        init_schema(conn)
        app.state.db = conn
        try:
            yield
        finally:
            conn.close()

    app = FastAPI(title="SecureChat relay", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.passwords = PasswordService(settings.argon2)
    app.state.relay = ConnectionManager()
    app.include_router(auth_router)
    app.include_router(keys_router)
    app.include_router(relay_router)

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "schema_version": schema_version(app.state.db),
        }

    return app
