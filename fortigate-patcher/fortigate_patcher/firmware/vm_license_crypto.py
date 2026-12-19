"""Deterministic cryptographic primitives for FortiOS VM-license artifacts."""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as metadata_version
from typing import TYPE_CHECKING, Any

from fortigate_patcher.domain.errors import FirmwareError

if TYPE_CHECKING:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa

MIN_CRYPTOGRAPHY_VERSION = (41, 0)
RSA_BITS = 2048
RSA_EXPONENT = 65537
CERT_NOT_VALID_BEFORE = datetime(2020, 1, 1, tzinfo=UTC)
CERT_NOT_VALID_AFTER = datetime(2099, 12, 31, 23, 59, 59, tzinfo=UTC)

_MASTER_DOMAIN = b"fortigate-patcher/fortios-vm-license-v2/master\0"
_EXPAND_DOMAIN = b"fortigate-patcher/fortios-vm-license-v2/expand\0"
_PRIME_BYTES = RSA_BITS // 16
_PRIME_ROUNDS = 64
_MAX_PRIME_ATTEMPTS = 1_000_000
_MIN_PRIME_DIFFERENCE = 1 << (RSA_BITS // 2 - 100)
_VERSION_PAIR_PATTERN = re.compile(r"^(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class CryptographyModules:
    """Lazily imported cryptography primitives validated against the minimum version."""

    x509: Any
    InvalidSignature: type[Exception]
    UnsupportedAlgorithm: type[Exception]
    hashes: Any
    serialization: Any
    padding: Any
    rsa: Any
    Cipher: Any
    algorithms: Any
    modes: Any
    NameOID: Any
    SignatureAlgorithmOID: Any


def _parse_version_pair(raw: str) -> tuple[int, int] | None:
    match = _VERSION_PAIR_PATTERN.match(raw.strip())
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def load_cryptography() -> CryptographyModules:
    """Import cryptography lazily and require at least version 41.0."""
    try:
        installed = metadata_version("cryptography")
    except PackageNotFoundError:
        installed = None
    parsed = _parse_version_pair(installed) if installed is not None else None
    if parsed is None or parsed < MIN_CRYPTOGRAPHY_VERSION:
        detected = installed or "not installed"
        min_text = f"{MIN_CRYPTOGRAPHY_VERSION[0]}.{MIN_CRYPTOGRAPHY_VERSION[1]}"
        raise FirmwareError(
            f"fortios-vm-license-v2 requires cryptography >= {min_text} "
            f"(detected {detected}); install python3-cryptography via your OS package manager "
            "or create a virtualenv: python3 -m venv .venv && "
            ".venv/bin/pip install -r requirements.txt"
        )
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.x509.oid import NameOID, SignatureAlgorithmOID
    except ImportError as exc:
        raise FirmwareError(
            f"cryptography {installed} metadata is present but the package cannot be imported: "
            f"{exc}"
        ) from exc
    return CryptographyModules(
        x509=x509,
        InvalidSignature=InvalidSignature,
        UnsupportedAlgorithm=UnsupportedAlgorithm,
        hashes=hashes,
        serialization=serialization,
        padding=padding,
        rsa=rsa,
        Cipher=Cipher,
        algorithms=algorithms,
        modes=modes,
        NameOID=NameOID,
        SignatureAlgorithmOID=SignatureAlgorithmOID,
    )


def cert_not_valid_before_utc(certificate: x509.Certificate) -> datetime:
    """Return the certificate validity start in UTC across cryptography 41+."""
    value = getattr(certificate, "not_valid_before_utc", None)
    if value is not None:
        return value
    return certificate.not_valid_before.replace(tzinfo=UTC)


def cert_not_valid_after_utc(certificate: x509.Certificate) -> datetime:
    """Return the certificate validity end in UTC across cryptography 41+."""
    value = getattr(certificate, "not_valid_after_utc", None)
    if value is not None:
        return value
    return certificate.not_valid_after.replace(tzinfo=UTC)


def _frame(value: bytes) -> bytes:
    """Return one unambiguous, length-prefixed derivation input."""
    return struct.pack(">I", len(value)) + value


def derive_master_seed(
    *, adapter: str, environment_uuid: bytes, sku: str, contract: str | None
) -> bytes:
    """Derive the v2 master seed from the complete normalized license identity."""
    if len(environment_uuid) != 16:
        raise ValueError("environment UUID must contain 16 bytes")
    try:
        adapter_bytes = adapter.encode("ascii")
        sku_bytes = sku.encode("ascii")
        contract_bytes = b"" if contract is None else contract.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("VM-license derivation inputs must be ASCII") from exc
    encoded = (
        _frame(adapter_bytes)
        + _frame(environment_uuid)
        + _frame(sku_bytes)
        + _frame(contract_bytes)
    )
    return hmac.new(_MASTER_DOMAIN, encoded, hashlib.sha256).digest()


def derive_bytes(
    seed: bytes, label: bytes, length: int, *, context: bytes = b""
) -> bytes:
    """Expand one master seed under a domain-separated label."""
    if len(seed) != hashlib.sha256().digest_size:
        raise ValueError("VM-license master seed must be 32 bytes")
    if not label or length < 0:
        raise ValueError("invalid VM-license derivation request")
    framed = _EXPAND_DOMAIN + _frame(label) + _frame(context)
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(
            hmac.new(seed, framed + struct.pack(">I", counter), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(output[:length])


def _small_primes(limit: int = 4096) -> tuple[int, ...]:
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[:2] = b"\x00\x00"
    for candidate in range(2, math.isqrt(limit) + 1):
        if sieve[candidate]:
            start = candidate * candidate
            sieve[start : limit + 1 : candidate] = b"\x00" * (
                ((limit - start) // candidate) + 1
            )
    return tuple(index for index, is_prime in enumerate(sieve) if is_prime)


_SMALL_PRIMES = _small_primes()


def _is_probable_prime(candidate: int, seed: bytes, label: bytes, attempt: int) -> bool:
    for divisor in _SMALL_PRIMES:
        if candidate == divisor:
            return True
        if candidate % divisor == 0:
            return False

    odd_part = candidate - 1
    power = 0
    while odd_part & 1 == 0:
        odd_part >>= 1
        power += 1

    candidate_bytes = candidate.to_bytes(_PRIME_BYTES, "big")
    round_context = (
        struct.pack(">I", attempt) + hashlib.sha256(candidate_bytes).digest()
    )
    base_material = derive_bytes(
        seed,
        b"rsa-primality/" + label,
        _PRIME_ROUNDS * _PRIME_BYTES,
        context=round_context,
    )
    for offset in range(0, len(base_material), _PRIME_BYTES):
        base = 2 + int.from_bytes(
            base_material[offset : offset + _PRIME_BYTES], "big"
        ) % (candidate - 3)
        value = pow(base, odd_part, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(power - 1):
            value = pow(value, 2, candidate)
            if value == candidate - 1:
                break
        else:
            return False
    return True


def _derive_prime(seed: bytes, label: bytes) -> int:
    for attempt in range(_MAX_PRIME_ATTEMPTS):
        raw = derive_bytes(
            seed,
            b"rsa-candidate/" + label,
            _PRIME_BYTES,
            context=struct.pack(">I", attempt),
        )
        candidate = int.from_bytes(raw, "big")
        candidate |= (1 << (_PRIME_BYTES * 8 - 1)) | (1 << (_PRIME_BYTES * 8 - 2)) | 1
        if math.gcd(candidate - 1, RSA_EXPONENT) != 1:
            continue
        if _is_probable_prime(candidate, seed, label, attempt):
            return candidate
    raise ValueError(
        f"could not derive deterministic RSA prime {label.decode('ascii')}"
    )


@lru_cache(maxsize=64)
def deterministic_rsa_private_numbers(seed: bytes) -> rsa.RSAPrivateNumbers:
    """Return validated RSA numbers derived only from *seed*."""
    rsa_mod = load_cryptography().rsa
    p = _derive_prime(seed, b"p")
    q = _derive_prime(seed, b"q")
    if p == q:
        raise ValueError("deterministic RSA prime streams collided")
    if abs(p - q) <= _MIN_PRIME_DIFFERENCE:
        raise ValueError("deterministic RSA primes are too close")
    if p < q:
        p, q = q, p
    modulus = p * q
    if modulus.bit_length() != RSA_BITS:
        raise ValueError("deterministic RSA modulus is not 2048 bits")
    private_exponent = pow(RSA_EXPONENT, -1, (p - 1) * (q - 1))
    return rsa_mod.RSAPrivateNumbers(
        p=p,
        q=q,
        d=private_exponent,
        dmp1=rsa_mod.rsa_crt_dmp1(private_exponent, p),
        dmq1=rsa_mod.rsa_crt_dmq1(private_exponent, q),
        iqmp=rsa_mod.rsa_crt_iqmp(p, q),
        public_numbers=rsa_mod.RSAPublicNumbers(RSA_EXPONENT, modulus),
    )


def deterministic_rsa_private_key(seed: bytes) -> rsa.RSAPrivateKey:
    """Construct a cryptography RSA key from deterministic private numbers."""
    return deterministic_rsa_private_numbers(seed).private_key()


def build_self_signed_certificate(
    private_key: rsa.RSAPrivateKey, common_name: str, serial_number: int
) -> x509.Certificate:
    """Build the minimal self-signed certificate consumed by FortiOS."""
    crypto = load_cryptography()
    name = crypto.x509.Name(
        [crypto.x509.NameAttribute(crypto.NameOID.COMMON_NAME, common_name)]
    )
    return (
        crypto.x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(serial_number)
        .not_valid_before(CERT_NOT_VALID_BEFORE)
        .not_valid_after(CERT_NOT_VALID_AFTER)
        .sign(private_key, crypto.hashes.SHA256())
    )


def certificate_pem(certificate: x509.Certificate) -> bytes:
    """Serialize a certificate using cryptography's canonical PEM framing."""
    serialization = load_cryptography().serialization
    return certificate.public_bytes(serialization.Encoding.PEM)


def private_key_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    """Serialize an unencrypted PKCS#1 RSA private key."""
    serialization = load_cryptography().serialization
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Encrypt block-aligned data with AES-128-CBC."""
    if len(key) != 16 or len(iv) != 16 or not data or len(data) % 16:
        raise ValueError("AES-128-CBC input has invalid lengths")
    crypto = load_cryptography()
    encryptor = crypto.Cipher(crypto.algorithms.AES128(key), crypto.modes.CBC(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Decrypt block-aligned data with AES-128-CBC."""
    if len(key) != 16 or len(iv) != 16 or not data or len(data) % 16:
        raise ValueError("AES-128-CBC input has invalid lengths")
    crypto = load_cryptography()
    decryptor = crypto.Cipher(crypto.algorithms.AES128(key), crypto.modes.CBC(iv)).decryptor()
    return decryptor.update(data) + decryptor.finalize()
