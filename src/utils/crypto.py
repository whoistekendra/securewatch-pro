"""
Cryptographic Utilities — Data Integrity & Secrets Management
--------------------------------------------------------------
Provides HMAC-SHA256 signing for event immutability and
a simple secrets accessor that reads exclusively from
environment variables (never from code or config files).
"""

import os
import hmac
import base64
import hashlib
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class SecretsManager:
    """
    Read-only secrets accessor backed by environment variables.
    Raises a clear RuntimeError if a required secret is absent,
    preventing the system from starting without proper credentials.
    """

    @staticmethod
    def get(key: str, required: bool = True) -> Optional[str]:
        """
        Retrieve a secret by environment variable name.

        Args:
            key:      Environment variable name.
            required: If True, raises RuntimeError when variable is missing.

        Returns:
            Secret string, or None if not required and absent.
        """
        value = os.environ.get(key)
        if value is None and required:
            raise RuntimeError(
                f"Required secret '{key}' is not set in the environment. "
                f"Populate your .env file and retry."
            )
        return value


class EventSigner:
    """
    HMAC-SHA256 signing for stored security events.

    Every event written to the database is signed with a server-side
    secret key. Any tampering with stored records is detectable by
    re-computing and comparing the signature — maintaining forensic
    integrity and auditability.
    """

    def __init__(self, signing_key_b64: str):
        """
        Args:
            signing_key_b64: Base64-encoded 32-byte signing key.
        """
        try:
            self._key = base64.b64decode(signing_key_b64.encode())
            if len(self._key) < 32:
                raise ValueError("Signing key must be at least 32 bytes.")
        except Exception as exc:
            logger.critical("Invalid signing key: %s", exc)
            raise

    def sign(self, payload: str) -> str:
        """
        Compute HMAC-SHA256 signature over the given payload string.

        Args:
            payload: Canonical string representation of the event.

        Returns:
            Hex-encoded HMAC-SHA256 digest.
        """
        mac = hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256)
        return mac.hexdigest()

    def verify(self, payload: str, signature: str) -> bool:
        """
        Verify that the payload matches the stored signature.

        Uses constant-time comparison to prevent timing attacks.
        """
        expected = self.sign(payload)
        return hmac.compare_digest(expected, signature)

    @staticmethod
    def canonical_payload(event: dict) -> str:
        """
        Produce a deterministic, canonical string from event fields
        for consistent signing regardless of dict key ordering.
        """
        import json
        return json.dumps(event, sort_keys=True, default=str)