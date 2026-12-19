"""Public build-time identity material."""

from __future__ import annotations

import base64
import binascii
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path

from .errors import CredentialError


@dataclass(frozen=True, slots=True)
class EnvironmentIdentity:
    """Public identity fields consumed by deterministic image builds."""

    environment_id: str
    directory: Path
    client_public_key: bytes
    client_fingerprint: str

    def validate(self) -> None:
        """Validate the UUID, single-line Ed25519 public key, and public fingerprint."""
        try:
            parsed = uuid.UUID(self.environment_id)
        except ValueError as exc:
            raise CredentialError("environment ID is not a UUID") from exc
        if str(parsed) != self.environment_id:
            raise CredentialError("environment ID must use canonical lowercase UUID form")
        stripped = self.client_public_key.strip()
        if not stripped or any(byte < 0x20 or byte == 0x7F for byte in stripped):
            raise CredentialError("client public key must be a single printable line")
        fields = stripped.split()
        if len(fields) < 2 or fields[0] != b"ssh-ed25519":
            raise CredentialError("client public key must be OpenSSH Ed25519 format")
        try:
            blob = base64.b64decode(fields[1], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CredentialError("client public key contains invalid base64") from exc
        header = struct.pack(">I", len(fields[0])) + fields[0]
        if (
            len(blob) != len(header) + 4 + 32
            or not blob.startswith(header)
            or struct.unpack_from(">I", blob, len(header))[0] != 32
        ):
            raise CredentialError("client public key has an invalid Ed25519 wire blob")
        if not self.client_fingerprint.startswith("SHA256:"):
            raise CredentialError("client public-key fingerprint is not SHA-256")
