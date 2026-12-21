"""Run the relay server: ``python -m securechat.server``.

Host and port come from SECURECHAT_HOST / SECURECHAT_PORT. TLS is configured
in #36; until then this listens on plain HTTP and must only be used locally.
"""

import os

import uvicorn

from securechat.server.app import create_app


def main() -> None:
    uvicorn.run(
        create_app(),
        host=os.getenv("SECURECHAT_HOST", "127.0.0.1"),
        port=int(os.getenv("SECURECHAT_PORT", "8443")),
        log_level=os.getenv("SECURECHAT_LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()
