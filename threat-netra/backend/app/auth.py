"""Single-analyst local authentication for the Threat Netra prototype."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets

from datetime import datetime, timedelta, timezone
from math import ceil

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .database import connection_scope


router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])

COOKIE_NAME = "netra_session"

PASSWORD_ITERATIONS = 310_000

LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW = timedelta(minutes=15)

# Demo account credentials
DEMO_EMAIL = "demo@threatnetra.local"
DEMO_PASSWORD = "ThreatNetra@2026"

_DUMMY_PASSWORD_HASH = (
    f"pbkdf2_sha256${PASSWORD_ITERATIONS}$"
    f"{bytes(16).hex()}${bytes(32).hex()}"
)


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    remember: bool = False


def _normalized_email(value: str) -> str:
    cleaned = value.strip()

    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", cleaned):
        raise HTTPException(
            status_code=422,
            detail="Enter a valid email address."
        )

    return cleaned.casefold()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_ITERATIONS
    )

    return (
        f"pbkdf2_sha256${PASSWORD_ITERATIONS}$"
        f"{salt.hex()}${digest.hex()}"
    )


def _check_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = encoded.split("$", 3)

        if algorithm != "pbkdf2_sha256":
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iterations)
        )

        return hmac.compare_digest(actual.hex(), digest_hex)

    except (ValueError, TypeError):
        return False


def valid_session(token: str | None) -> bool:

    if not token:
        return False

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    with connection_scope() as connection:

        row = connection.execute(
            """
            SELECT 1
            FROM auth_sessions
            WHERE token_hash=? AND expires_at>?
            """,
            (token_hash, _now().isoformat())
        ).fetchone()

    return row is not None


def _create_session(
    response: Response,
    user_id: int,
    remember: bool
) -> None:

    now = _now()

    lifetime = (
        timedelta(days=30)
        if remember
        else timedelta(hours=12)
    )

    token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    with connection_scope() as connection:

        connection.execute(
            "DELETE FROM auth_sessions WHERE expires_at<=?",
            (now.isoformat(),)
        )

        connection.execute(
            """
            INSERT INTO auth_sessions
            (user_id, token_hash, expires_at, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                user_id,
                token_hash,
                (now + lifetime).isoformat(),
                now.isoformat()
            )
        )

    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=int(lifetime.total_seconds()),
        httponly=True,
        secure=os.getenv(
            "THREAT_NETRA_COOKIE_SECURE", "false"
        ).strip().lower() in {"1", "true", "yes"},
        samesite="strict",
        path="/"
    )


# --------------------------------------------------
# AUTH STATUS
# --------------------------------------------------

@router.get("/status")
def auth_status() -> dict[str, bool]:

    with connection_scope() as connection:

        configured = connection.execute(
            """
            SELECT 1
            FROM local_users
            WHERE email != ?
            LIMIT 1
            """,
            (DEMO_EMAIL,)
        ).fetchone() is not None

    return {
        "account_configured": configured
    }


# --------------------------------------------------
# CREATE NORMAL ANALYST ACCOUNT
# --------------------------------------------------

@router.post("/setup")
def setup_account(
    credentials: Credentials,
    response: Response
) -> dict[str, str]:

    email = _normalized_email(credentials.email)

    if email == DEMO_EMAIL:
        raise HTTPException(
            status_code=400,
            detail="This email is reserved for demo access."
        )

    now = _now().isoformat()

    encoded_password = _hash_password(
        credentials.password
    )

    with connection_scope() as connection:

        connection.execute("BEGIN IMMEDIATE")

        existing = connection.execute(
            """
            SELECT 1
            FROM local_users
            WHERE email != ?
            LIMIT 1
            """,
            (DEMO_EMAIL,)
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=409,
                detail=(
                    "The local analyst account has already "
                    "been created. Sign in instead."
                )
            )

        user_id = connection.execute(
            """
            INSERT INTO local_users
            (email, password_hash, created_at)
            VALUES (?, ?, ?)
            """,
            (email, encoded_password, now)
        ).lastrowid

    _create_session(
        response,
        int(user_id),
        credentials.remember
    )

    return {
        "status": "created"
    }


# --------------------------------------------------
# NORMAL LOGIN
# --------------------------------------------------

@router.post("/login")
def login(
    credentials: Credentials,
    request: Request,
    response: Response
) -> dict[str, str]:

    email = _normalized_email(credentials.email)

    client_host = (
        request.client.host
        if request.client
        else "unknown"
    )

    client_key = hashlib.sha256(
        f"threat-netra-login\0{client_host}".encode("utf-8")
    ).hexdigest()

    now = _now()

    cutoff = (
        now - LOGIN_FAILURE_WINDOW
    ).isoformat()

    blocked_retry_seconds = 0

    authenticated_user_id: int | None = None

    with connection_scope() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            DELETE FROM auth_login_attempts
            WHERE attempted_at < ?
            """,
            (cutoff,)
        )

        failed_attempts = connection.execute(
            """
            SELECT COUNT(*)
            FROM auth_login_attempts
            WHERE client_key=? AND attempted_at>=?
            """,
            (client_key, cutoff)
        ).fetchone()[0]

        if failed_attempts >= LOGIN_FAILURE_LIMIT:

            oldest = connection.execute(
                """
                SELECT MIN(attempted_at)
                FROM auth_login_attempts
                WHERE client_key=? AND attempted_at>=?
                """,
                (client_key, cutoff)
            ).fetchone()[0]

            oldest_at = (
                datetime.fromisoformat(oldest)
                if oldest
                else now
            )

            blocked_until = (
                oldest_at + LOGIN_FAILURE_WINDOW
            )

            blocked_retry_seconds = max(
                1,
                ceil((blocked_until - now).total_seconds())
            )

        else:

            row = connection.execute(
                """
                SELECT id, password_hash
                FROM local_users
                WHERE email=?
                """,
                (email,)
            ).fetchone()

            stored_hash = (
                row["password_hash"]
                if row
                else _DUMMY_PASSWORD_HASH
            )

            password_matches = _check_password(
                credentials.password,
                stored_hash
            )

            if row and password_matches:

                authenticated_user_id = int(row["id"])

                connection.execute(
                    """
                    DELETE FROM auth_login_attempts
                    WHERE client_key=?
                    """,
                    (client_key,)
                )

            else:

                connection.execute(
                    """
                    INSERT INTO auth_login_attempts
                    (client_key, attempted_at)
                    VALUES (?, ?)
                    """,
                    (client_key, now.isoformat())
                )

    if blocked_retry_seconds:

        raise HTTPException(
            status_code=429,
            detail=(
                "Too many failed sign-in attempts. "
                "Wait before trying again."
            ),
            headers={
                "Retry-After": str(blocked_retry_seconds)
            }
        )

    if authenticated_user_id is None:

        raise HTTPException(
            status_code=401,
            detail="Email or password is incorrect."
        )

    _create_session(
        response,
        authenticated_user_id,
        credentials.remember
    )

    return {
        "status": "signed_in"
    }


# --------------------------------------------------
# DEMO LOGIN
# --------------------------------------------------

@router.post("/demo-login")
def demo_login(
    response: Response
) -> dict[str, str]:

    now = _now().isoformat()

    with connection_scope() as connection:

        connection.execute("BEGIN IMMEDIATE")

        demo_user = connection.execute(
            """
            SELECT id
            FROM local_users
            WHERE email=?
            """,
            (DEMO_EMAIL,)
        ).fetchone()

        if demo_user:

            user_id = int(demo_user["id"])

        else:

            encoded_password = _hash_password(
                DEMO_PASSWORD
            )

            user_id = connection.execute(
                """
                INSERT INTO local_users
                (email, password_hash, created_at)
                VALUES (?, ?, ?)
                """,
                (
                    DEMO_EMAIL,
                    encoded_password,
                    now
                )
            ).lastrowid

    _create_session(
        response,
        int(user_id),
        remember=False
    )

    return {
        "status": "demo_signed_in"
    }


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@router.post("/logout")
def logout(
    request: Request,
    response: Response
) -> dict[str, str]:

    token = request.cookies.get(COOKIE_NAME)

    if token:

        token_hash = hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

        with connection_scope() as connection:

            connection.execute(
                """
                DELETE FROM auth_sessions
                WHERE token_hash=?
                """,
                (token_hash,)
            )

    response.delete_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict"
    )

    return {
        "status": "signed_out"
    }