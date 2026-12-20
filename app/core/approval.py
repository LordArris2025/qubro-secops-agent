"""Approval Gate.

Token (canonical formula, identical in code, README and the proposal PDF):

    signature = HMAC-SHA256(APPROVAL_SECRET, payload_sha256 + "|" + nonce + "|" + expires_at)

The token binds the approval to the exact payload (SHA-256 of its canonical JSON), a random
nonce and an expiry. Issued nonces live in SQLite and are consumed with a single atomic
`UPDATE ... WHERE used_at IS NULL`, so a token works exactly once even under concurrent
requests and across process restarts (a replay returns code `replayed`, which the API maps
to HTTP 409). Execution re-hashes the stored payload and rejects any mismatch.

Note: APPROVAL_SECRET must stay stable across restarts for old tokens to verify; if it is
unset a random one is generated per process and earlier tokens simply fail the signature check.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path


class ApprovalError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_sha256(payload: dict) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def sign(secret: bytes, sha: str, nonce: str, expires_at: int) -> str:
    return hmac.new(secret, f"{sha}|{nonce}|{expires_at}".encode(), hashlib.sha256).hexdigest()


class ApprovalGate:
    def __init__(
        self,
        secret: str,
        ttl_seconds: int = 600,
        clock: Callable[[], float] = time.time,
        db_path: str | Path = ":memory:",
    ):
        self._secret = secret.encode("utf-8")
        self._ttl = ttl_seconds
        self._clock = clock
        if str(db_path) != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()  # serialises statements on the shared connection only
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS approvals ("
                "nonce TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL, expires_at INTEGER NOT NULL, "
                "approver TEXT NOT NULL, issued_at INTEGER NOT NULL, used_at INTEGER)"
            )

    def issue(self, payload: dict, approver: str) -> dict:
        sha = payload_sha256(payload)
        nonce = secrets.token_hex(16)
        now = int(self._clock())
        expires_at = now + self._ttl
        with self._lock:
            self._db.execute(
                "INSERT INTO approvals (nonce, payload_sha256, expires_at, approver, issued_at) VALUES (?,?,?,?,?)",
                (nonce, sha, expires_at, approver, now),
            )
        return {
            "payload_sha256": sha,
            "nonce": nonce,
            "expires_at": expires_at,
            "signature": sign(self._secret, sha, nonce, expires_at),
            "approver": approver,
        }

    def verify_and_consume(self, token: dict, payload: dict, allowed_repos: list[str]) -> None:
        try:
            sha, nonce, exp, sig = token["payload_sha256"], token["nonce"], int(token["expires_at"]), token["signature"]
        except (KeyError, TypeError, ValueError) as exc:
            raise ApprovalError("bad_token", "malformed approval token") from exc
        if not hmac.compare_digest(sig, sign(self._secret, sha, nonce, exp)):
            raise ApprovalError("bad_token", "invalid token signature")
        with self._lock:
            row = self._db.execute(
                "SELECT payload_sha256, expires_at, used_at FROM approvals WHERE nonce = ?", (nonce,)
            ).fetchone()
        if row is None or row[0] != sha or row[1] != exp:
            raise ApprovalError("bad_token", "unknown token")
        if row[2] is not None:
            raise ApprovalError("replayed", "approval token already used")
        if self._clock() > exp:
            raise ApprovalError("expired", "approval token expired")
        if payload_sha256(payload) != sha:
            raise ApprovalError("mismatch", "payload changed after approval")
        if payload.get("repo") not in allowed_repos:
            raise ApprovalError("repo_not_allowed", "target repository is not in the allowlist")
        # Atomic single-use: only one caller can flip used_at from NULL.
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET used_at = ? WHERE nonce = ? AND used_at IS NULL", (int(self._clock()), nonce)
            )
        if cur.rowcount != 1:
            raise ApprovalError("replayed", "approval token already used")
