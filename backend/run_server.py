"""Start Threat Netra on port 8000, with a clear local fallback if occupied."""

from __future__ import annotations

import socket
from pathlib import Path

PREFERRED_PORT = 8000
FALLBACK_PORTS = (8080, 8081, 8001, 8082, 8765)
HOST = "127.0.0.1"
PROJECT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_DIR / "backend"


def _can_bind(host: str, port: int) -> bool:
    """Check that this local address and TCP port can be bound right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as candidate:
        try:
            candidate.bind((host, port))
            candidate.listen(1)
            return True
        except OSError:
            return False


def choose_port(host: str = HOST, preferred: int = PREFERRED_PORT,
                fallbacks: tuple[int, ...] = FALLBACK_PORTS) -> int | None:
    """Prefer the requested port, then the first available documented fallback."""
    for port in dict.fromkeys((preferred, *fallbacks)):
        if 1 <= port <= 65535 and _can_bind(host, port):
            return port
    return None


def main() -> None:
    port = choose_port()
    if port is None:
        tried = ", ".join(map(str, dict.fromkeys((PREFERRED_PORT, *FALLBACK_PORTS))))
        raise SystemExit(f"Threat Netra could not bind any local port ({tried}). Close another local server or free one of those ports, then retry.")

    if port != PREFERRED_PORT:
        print(f"Port {PREFERRED_PORT} is unavailable; using port {port} instead.", flush=True)
    print(f"Threat Netra will be available at http://{HOST}:{port}/", flush=True)

    import uvicorn

    uvicorn.run(
        "app.main:app",
        app_dir=str(BACKEND_DIR),
        host=HOST,
        port=port,
    )


if __name__ == "__main__":
    main()
