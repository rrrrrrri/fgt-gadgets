"""Deterministic, self-generated FortiOS VM-license artifacts."""

from __future__ import annotations

import base64
import binascii
import re
import struct
import uuid
from dataclasses import dataclass
from datetime import date
from typing import TYPE_CHECKING, Protocol

from fortigate_patcher.domain.errors import FirmwareError, VerificationError
from fortigate_patcher.domain.profile import LicenseSpec

from .vm_license_crypto import (
    CERT_NOT_VALID_AFTER,
    CERT_NOT_VALID_BEFORE,
    RSA_BITS,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    build_self_signed_certificate,
    cert_not_valid_after_utc,
    cert_not_valid_before_utc,
    certificate_pem,
    derive_bytes,
    derive_master_seed,
    deterministic_rsa_private_key,
    deterministic_rsa_private_numbers,
    load_cryptography,
    private_key_pem,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import rsa

LICENSE_ADAPTER = "fortios-vm-license-v2"
LICENSE_MAGIC = 0x13A38693
LICENSE_VERSION = 1
LICENSE_HEADER_SIZE = 32
LICENSE_MAX_CONTRACT_SIZE = 4096
LICENSE_MAX_CIPHERTEXT_SIZE = 16 * 1024
LICENSE_CREATEDATE = "Wed Jan  1 00:00:00 2020"

_PEM_PATTERN = re.compile(
    r"-----BEGIN ([A-Z0-9][A-Z0-9 -]*)-----\r\n"
    r"([A-Za-z0-9+/=\r\n]+?)"
    r"-----END \1-----\r\n"
)
_CONTRACT_ENTRY_PATTERN = re.compile(
    r"(?P<service>[A-Z0-9]{4}):(?P<level>[1-5]):"
    r"(?P<start>[0-9]{8}):(?P<expiry>[0-9]{8})"
)
_SKU_PATTERN = re.compile(r"[A-Z0-9]{6}")


@dataclass(frozen=True, slots=True)
class VmLicenseIdentity:
    """Stable VM identity derived from one persistent environment UUID."""

    serial: str
    uuid_hex: str


@dataclass(frozen=True, slots=True)
class _LicenseContext:
    identity: VmLicenseIdentity
    master_seed: bytes


@dataclass(frozen=True, slots=True)
class _TlvField:
    name: str
    kind: str
    value: bytes


def derive_vm_license_identity(environment_id: str, sku: str) -> VmLicenseIdentity:
    """Derive a stable 16-character serial and 32-character UUID value."""
    try:
        parsed = uuid.UUID(environment_id)
    except (ValueError, AttributeError) as exc:
        raise FirmwareError("VM-license environment ID is not a UUID") from exc
    if str(parsed) != environment_id:
        raise FirmwareError("VM-license environment ID is not canonical")
    uuid_hex = parsed.hex
    return VmLicenseIdentity(serial=sku + uuid_hex[:10].upper(), uuid_hex=uuid_hex)


def _license_context(spec: LicenseSpec, environment_id: str) -> _LicenseContext:
    if spec.adapter != LICENSE_ADAPTER:
        raise FirmwareError(f"unsupported VM-license adapter: {spec.adapter}")
    if _SKU_PATTERN.fullmatch(spec.sku) is None:
        raise FirmwareError(
            "VM-license SKU must contain six uppercase letters or digits"
        )
    if spec.contract is not None:
        validate_vm_license_contract(spec.contract)
    identity = derive_vm_license_identity(environment_id, spec.sku)
    parsed = uuid.UUID(environment_id)
    try:
        master_seed = derive_master_seed(
            adapter=spec.adapter,
            environment_uuid=parsed.bytes,
            sku=spec.sku,
            contract=spec.contract,
        )
    except ValueError as exc:
        raise FirmwareError(str(exc)) from exc
    return _LicenseContext(identity=identity, master_seed=master_seed)


class VmLicenseAdapter(Protocol):
    """Strategy interface for deterministic per-environment VM licenses."""

    def build(self, spec: LicenseSpec, environment_id: str) -> bytes:
        """Build and internally verify one license artifact."""
        ...

    def verify(
        self, data: bytes, spec: LicenseSpec, environment_id: str
    ) -> VmLicenseIdentity:
        """Independently parse and verify one license artifact."""
        ...


class FortiosVmLicenseV2Adapter:
    """Self-generated single-block FortiOS VM-license adapter."""

    def build(self, spec: LicenseSpec, environment_id: str) -> bytes:
        context = _license_context(spec, environment_id)
        crypto = load_cryptography()
        try:
            private_key = deterministic_rsa_private_key(context.master_seed)
            certificate = build_self_signed_certificate(
                private_key,
                context.identity.serial,
                _certificate_serial(context.master_seed),
            )
            fields = [
                ("SERIALNO", context.identity.serial.encode("ascii")),
                ("CERT", certificate_pem(certificate)),
                ("KEY", private_key_pem(private_key)),
                ("CREATEDATE", LICENSE_CREATEDATE.encode("ascii")),
                ("UUID", context.identity.uuid_hex.encode("ascii")),
            ]
            if spec.contract is not None:
                fields.append(("CONTRACT", spec.contract.encode("ascii")))
            plaintext = _encode_plaintext(
                derive_bytes(context.master_seed, b"plaintext-prefix", 4), fields
            )
            header = derive_bytes(
                context.master_seed, b"license-container-header", LICENSE_HEADER_SIZE
            )
            ciphertext = aes_cbc_encrypt(header[:16], header[:16], plaintext)
        except (ValueError, UnicodeEncodeError, crypto.UnsupportedAlgorithm) as exc:
            raise FirmwareError(
                f"cannot generate VM-license cryptographic material: {exc}"
            ) from exc

        result = _wrap_pem(
            "FGT VM LICENSE", _encode_license_container(header, ciphertext)
        )
        try:
            verified = self.verify(result, spec, environment_id)
        except VerificationError as exc:
            raise FirmwareError(
                f"generated VM-license failed verification: {exc}"
            ) from exc
        if verified != context.identity:
            raise FirmwareError("generated VM-license identity failed its round trip")
        return result

    def verify(
        self, data: bytes, spec: LicenseSpec, environment_id: str
    ) -> VmLicenseIdentity:
        try:
            crypto = load_cryptography()
        except FirmwareError as exc:
            raise VerificationError(str(exc)) from exc
        try:
            return _verify_v2_license(data, spec, environment_id)
        except VerificationError:
            raise
        except (FirmwareError, crypto.UnsupportedAlgorithm, ValueError, TypeError) as exc:
            raise VerificationError(str(exc)) from exc


LICENSE_ADAPTERS: dict[str, VmLicenseAdapter] = {
    LICENSE_ADAPTER: FortiosVmLicenseV2Adapter(),
}


def build_vm_license(spec: LicenseSpec, environment_id: str) -> bytes:
    """Build the exact license artifact configured by *spec*."""
    try:
        adapter = LICENSE_ADAPTERS[spec.adapter]
    except KeyError as exc:
        raise FirmwareError(f"unsupported VM-license adapter: {spec.adapter}") from exc
    return adapter.build(spec, environment_id)


def verify_vm_license(
    data: bytes, spec: LicenseSpec, environment_id: str
) -> VmLicenseIdentity:
    """Strictly verify a deterministic license without rebuilding the artifact."""
    try:
        adapter = LICENSE_ADAPTERS[spec.adapter]
    except KeyError as exc:
        raise VerificationError(
            f"unsupported VM-license adapter: {spec.adapter}"
        ) from exc
    return adapter.verify(data, spec, environment_id)


def validate_vm_license_contract(contract: str) -> None:
    """Validate comma-separated FortiOS VM-license CONTRACT entries and date ordering."""
    if not contract or len(contract) > LICENSE_MAX_CONTRACT_SIZE:
        raise FirmwareError(
            f"VM-license CONTRACT must contain 1-{LICENSE_MAX_CONTRACT_SIZE} characters"
        )
    entries = contract.split(",")
    services: set[str] = set()
    for entry in entries:
        match = _CONTRACT_ENTRY_PATTERN.fullmatch(entry)
        if match is None:
            raise FirmwareError(
                "VM-license CONTRACT entries must use "
                "SERVICE:LEVEL:START_DATE:EXPIRY_DATE"
            )
        service = match.group("service")
        if service in services:
            raise FirmwareError(f"VM-license CONTRACT has duplicate service {service}")
        services.add(service)
        start = _parse_contract_date(match.group("start"))
        expiry = _parse_contract_date(match.group("expiry"))
        if expiry <= start:
            raise FirmwareError(
                f"VM-license CONTRACT {service} expiry is not after its start"
            )


def _parse_contract_date(value: str) -> date:
    try:
        return date(int(value[:4]), int(value[4:6]), int(value[6:8]))
    except ValueError as exc:
        raise FirmwareError(f"VM-license CONTRACT has invalid date {value}") from exc


def _certificate_serial(seed: bytes) -> int:
    serial = int.from_bytes(derive_bytes(seed, b"certificate-serial", 20), "big")
    serial &= (1 << 159) - 1
    return serial or 1


def _encode_string_field(name: str, value: bytes) -> bytes:
    try:
        name_bytes = name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FirmwareError("VM-license TLV name is not ASCII") from exc
    if not name_bytes or len(name_bytes) > 32 or b"\0" in value:
        raise FirmwareError(f"VM-license {name} field is invalid")
    encoded_value = value + b"\0"
    if len(encoded_value) > 0xFFFF:
        raise FirmwareError(f"VM-license {name} field is too large")
    return (
        bytes((len(name_bytes),))
        + name_bytes
        + b"s"
        + struct.pack("<H", len(encoded_value))
        + encoded_value
    )


def _encode_plaintext(prefix: bytes, fields: list[tuple[str, bytes]]) -> bytes:
    if len(prefix) != 4:
        raise FirmwareError("VM-license plaintext prefix must be four bytes")
    plaintext = bytearray(prefix + struct.pack("<II", LICENSE_MAGIC, LICENSE_VERSION))
    for name, value in fields:
        plaintext.extend(_encode_string_field(name, value))
    plaintext.append(1)
    plaintext.extend(b"\0" * (-len(plaintext) % 16))
    if len(plaintext) > LICENSE_MAX_CIPHERTEXT_SIZE:
        raise FirmwareError("VM-license plaintext exceeds the supported size")
    return bytes(plaintext)


def _parse_plaintext_fields(plaintext: bytes) -> tuple[bytes, tuple[_TlvField, ...]]:
    if len(plaintext) < 16 or len(plaintext) % 16:
        raise FirmwareError("VM-license plaintext has an unexpected size")
    if struct.unpack_from("<I", plaintext, 4)[0] != LICENSE_MAGIC:
        raise FirmwareError("VM-license plaintext magic is invalid")
    if struct.unpack_from("<I", plaintext, 8)[0] != LICENSE_VERSION:
        raise FirmwareError("VM-license plaintext version is unsupported")

    fields: list[_TlvField] = []
    names: set[str] = set()
    offset = 12
    while offset < len(plaintext):
        name_size = plaintext[offset]
        if name_size == 1:
            if any(plaintext[offset + 1 :]):
                raise FirmwareError(
                    "VM-license plaintext has non-zero terminator padding"
                )
            return plaintext[:4], tuple(fields)
        if name_size == 0 or name_size > 32:
            raise FirmwareError("VM-license plaintext has an invalid TLV terminator")
        name_start = offset + 1
        kind_offset = name_start + name_size
        length_offset = kind_offset + 1
        if length_offset + 2 > len(plaintext):
            raise FirmwareError("VM-license plaintext has a truncated TLV header")
        try:
            name = plaintext[name_start:kind_offset].decode("ascii")
            kind = chr(plaintext[kind_offset])
        except (UnicodeDecodeError, ValueError) as exc:
            raise FirmwareError(
                "VM-license plaintext has a non-ASCII TLV header"
            ) from exc
        if kind not in {"s", "n"}:
            raise FirmwareError(f"VM-license TLV {name!r} has an invalid kind")
        value_size = struct.unpack_from("<H", plaintext, length_offset)[0]
        value_start = length_offset + 2
        value_end = value_start + value_size
        if value_end > len(plaintext):
            raise FirmwareError(f"VM-license TLV {name!r} is truncated")
        if name in names:
            raise FirmwareError(f"VM-license plaintext has duplicate TLV {name!r}")
        names.add(name)
        fields.append(_TlvField(name, kind, plaintext[value_start:value_end]))
        offset = value_end
    raise FirmwareError("VM-license plaintext has no terminator")


def _string_value(field: _TlvField) -> bytes:
    if (
        field.kind != "s"
        or not field.value.endswith(b"\0")
        or b"\0" in field.value[:-1]
    ):
        raise FirmwareError(f"VM-license {field.name} field is not a canonical string")
    return field.value[:-1]


def _ascii_value(field: _TlvField) -> str:
    try:
        return _string_value(field).decode("ascii")
    except UnicodeDecodeError as exc:
        raise FirmwareError(f"VM-license {field.name} field is not ASCII") from exc


def _decode_pem_blocks(data: bytes) -> dict[str, bytes]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FirmwareError("VM-license artifact is not ASCII PEM") from exc
    blocks: dict[str, bytes] = {}
    cursor = 0
    for match in _PEM_PATTERN.finditer(text):
        if match.start() != cursor:
            raise FirmwareError("VM-license PEM contains unexpected bytes")
        name = match.group(1)
        if name in blocks:
            raise FirmwareError(f"VM-license PEM has a duplicate {name} block")
        encoded = "".join(match.group(2).split())
        try:
            blocks[name] = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise FirmwareError(f"VM-license {name} block is invalid base64") from exc
        cursor = match.end()
    if cursor != len(text) or not blocks:
        raise FirmwareError("VM-license PEM framing is invalid")
    return blocks


def _wrap_pem(name: str, data: bytes) -> bytes:
    encoded = base64.b64encode(data).decode("ascii")
    lines = "\r\n".join(
        encoded[index : index + 64] for index in range(0, len(encoded), 64)
    )
    return f"-----BEGIN {name}-----\r\n{lines}\r\n-----END {name}-----\r\n".encode(
        "ascii"
    )


def _decode_license_container(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 8:
        raise FirmwareError("VM-license container is truncated")
    header_size = struct.unpack_from("<I", data, 0)[0]
    if header_size != LICENSE_HEADER_SIZE:
        raise FirmwareError("VM-license container has an unexpected header size")
    ciphertext_size_offset = 4 + header_size
    if len(data) < ciphertext_size_offset + 4:
        raise FirmwareError("VM-license container has no ciphertext length")
    ciphertext_size = struct.unpack_from("<I", data, ciphertext_size_offset)[0]
    ciphertext_offset = ciphertext_size_offset + 4
    if (
        ciphertext_size == 0
        or ciphertext_size % 16
        or ciphertext_size > LICENSE_MAX_CIPHERTEXT_SIZE
    ):
        raise FirmwareError("VM-license container has an unexpected ciphertext size")
    if ciphertext_offset + ciphertext_size != len(data):
        raise FirmwareError("VM-license container length is inconsistent")
    return data[4:ciphertext_size_offset], data[ciphertext_offset:]


def _encode_license_container(header: bytes, ciphertext: bytes) -> bytes:
    if (
        len(header) != LICENSE_HEADER_SIZE
        or not ciphertext
        or len(ciphertext) % 16
        or len(ciphertext) > LICENSE_MAX_CIPHERTEXT_SIZE
    ):
        raise FirmwareError("VM-license container components have invalid lengths")
    return (
        struct.pack("<I", len(header))
        + header
        + struct.pack("<I", len(ciphertext))
        + ciphertext
    )


def _private_number_tuple(numbers: rsa.RSAPrivateNumbers) -> tuple[int, ...]:
    return (
        numbers.p,
        numbers.q,
        numbers.d,
        numbers.dmp1,
        numbers.dmq1,
        numbers.iqmp,
        numbers.public_numbers.e,
        numbers.public_numbers.n,
    )


def _verify_certificate_and_key(
    certificate_data: bytes,
    private_key_data: bytes,
    context: _LicenseContext,
) -> None:
    crypto = load_cryptography()
    try:
        certificate = crypto.x509.load_pem_x509_certificate(certificate_data)
        loaded_key = crypto.serialization.load_pem_private_key(private_key_data, password=None)
    except (ValueError, TypeError) as exc:
        raise FirmwareError(
            "VM-license certificate or private key is invalid PEM"
        ) from exc
    if not isinstance(loaded_key, crypto.rsa.RSAPrivateKey):
        raise FirmwareError("VM-license KEY is not an RSA private key")
    if loaded_key.key_size != RSA_BITS:
        raise FirmwareError("VM-license RSA key is not 2048 bits")
    if private_key_pem(loaded_key) != private_key_data:
        raise FirmwareError("VM-license RSA private key is not canonical PKCS#1 PEM")
    if certificate_pem(certificate) != certificate_data:
        raise FirmwareError("VM-license certificate is not canonical PEM")

    expected_name = crypto.x509.Name(
        [crypto.x509.NameAttribute(crypto.NameOID.COMMON_NAME, context.identity.serial)]
    )
    if certificate.subject != expected_name or certificate.issuer != expected_name:
        raise FirmwareError("VM-license certificate CN does not match its serial")
    if certificate.serial_number != _certificate_serial(context.master_seed):
        raise FirmwareError("VM-license certificate serial number is not deterministic")
    if cert_not_valid_before_utc(certificate) != CERT_NOT_VALID_BEFORE:
        raise FirmwareError("VM-license certificate start date is invalid")
    if cert_not_valid_after_utc(certificate) != CERT_NOT_VALID_AFTER:
        raise FirmwareError("VM-license certificate expiry date is invalid")
    if certificate.version != crypto.x509.Version.v3 or len(certificate.extensions) != 0:
        raise FirmwareError("VM-license certificate structure is unexpected")
    if certificate.signature_algorithm_oid != crypto.SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise FirmwareError("VM-license certificate signature algorithm is invalid")
    if not isinstance(certificate.signature_hash_algorithm, crypto.hashes.SHA256):
        raise FirmwareError("VM-license certificate signature hash is invalid")

    public_key = certificate.public_key()
    if not isinstance(public_key, crypto.rsa.RSAPublicKey):
        raise FirmwareError("VM-license certificate public key is not RSA")
    if public_key.public_numbers() != loaded_key.public_key().public_numbers():
        raise FirmwareError("VM-license certificate and private key do not match")
    expected_numbers = deterministic_rsa_private_numbers(context.master_seed)
    if _private_number_tuple(loaded_key.private_numbers()) != _private_number_tuple(
        expected_numbers
    ):
        raise FirmwareError(
            "VM-license private key differs from its deterministic derivation"
        )
    try:
        public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            crypto.padding.PKCS1v15(),
            crypto.hashes.SHA256(),
        )
    except crypto.InvalidSignature as exc:
        raise FirmwareError("VM-license certificate self-signature is invalid") from exc


def _verify_v2_license(
    data: bytes, spec: LicenseSpec, environment_id: str
) -> VmLicenseIdentity:
    context = _license_context(spec, environment_id)
    blocks = _decode_pem_blocks(data)
    if tuple(blocks) != ("FGT VM LICENSE",):
        raise FirmwareError(
            "VM-license v2 must contain exactly one FGT VM LICENSE block"
        )
    if _wrap_pem("FGT VM LICENSE", blocks["FGT VM LICENSE"]) != data:
        raise FirmwareError("VM-license PEM framing is not canonical")
    header, ciphertext = _decode_license_container(blocks["FGT VM LICENSE"])
    expected_header = derive_bytes(
        context.master_seed, b"license-container-header", LICENSE_HEADER_SIZE
    )
    if header != expected_header:
        raise FirmwareError("VM-license container header is not deterministic")
    try:
        plaintext = aes_cbc_decrypt(header[:16], header[:16], ciphertext)
    except ValueError as exc:
        raise FirmwareError(str(exc)) from exc
    prefix, fields = _parse_plaintext_fields(plaintext)
    if prefix != derive_bytes(context.master_seed, b"plaintext-prefix", 4):
        raise FirmwareError("VM-license plaintext prefix is not deterministic")

    expected_names = ["SERIALNO", "CERT", "KEY", "CREATEDATE", "UUID"]
    if spec.contract is not None:
        expected_names.append("CONTRACT")
    if [field.name for field in fields] != expected_names:
        raise FirmwareError("VM-license TLV fields are missing, extra, or out of order")
    if any(field.kind != "s" for field in fields):
        raise FirmwareError("VM-license v2 fields must all be strings")
    by_name = {field.name: field for field in fields}
    if _ascii_value(by_name["SERIALNO"]) != context.identity.serial:
        raise FirmwareError("VM-license serial does not match the environment")
    if _ascii_value(by_name["CREATEDATE"]) != LICENSE_CREATEDATE:
        raise FirmwareError("VM-license creation date is invalid")
    if _ascii_value(by_name["UUID"]) != context.identity.uuid_hex:
        raise FirmwareError("VM-license UUID does not match the environment")
    if spec.contract is not None and _ascii_value(by_name["CONTRACT"]) != spec.contract:
        raise FirmwareError("VM-license CONTRACT does not match the profile")
    _verify_certificate_and_key(
        _string_value(by_name["CERT"]),
        _string_value(by_name["KEY"]),
        context,
    )
    return context.identity
