# Architecture and design

## Goals

The design separates stable workflow code from version-specific data. Adding a firmware build that
uses the existing FortiOS 8 formats requires one TOML profile, not another build script. New binary
formats are introduced as named adapters and registered once in the generic firmware layer.

The launcher and Python package are siblings. Paths below are relative to `fortigate-patcher/`:

```text
fortigate-patcher       Python launcher
fortigate_patcher/
├── cli.py              argument parsing, progress and exit status
├── application/        use cases: profiles, host check, decrypt, build, verify, disk, QEMU
├── domain/             profiles, policies, manifests, plans and errors
├── firmware/           formats, transforms, resource loading and stock validation
├── platform/           processes, host OS/GRUB adapters, file persistence, disks, mounts and credentials
├── profiles/           build-specific TOML data
└── resources/
    ├── binaries/       third-party assets
    └── guest/          scripts for the guest OS
```

Profiles and assets are loaded through `importlib.resources`, independently of the caller's
working directory. The [asset inventory](THIRD_PARTY.md) distinguishes tracked files from
restricted inputs that are not distributed with the source.

## Build data flow

```text
verified stock BOOT ──┬── flatkc ── gzip kernel ELF ── guarded patches ── flatkc_p
                     │
                     └── rootfs.gz ── RSA trailer ── stream decrypt ── gzip/newc
                                                           │
 environment public key + policy ── guest payload ── bin.tar.xz/newc patches
                                                           │
                                                           └── stream encrypt
                                                                 └── rootfs_p.gz

 environment UUID + profile SKU/CONTRACT ── domain-separated derivation
                                              ├── AES header + RSA/X.509 material
                                              └── canonical TLVs ── etc/vm.lic

flatkc_p + rootfs_p.gz + optional vm.lic + stock files + GRUB + debugger runtime
                              └── BUILD_MANIFEST.json ── full static verification
```

The FortiOS scanner continues to see the original
`flatkc`, `rootfs.gz`, signatures, checksums, and libraries. GRUB loads `flatkc_p` from partition 1
and `rootfs_p.gz` from the separate `FGT_PATCH` partition 4.

## Protected rootfs container

The kernel ELF contains an XOR-obfuscated 2048-bit RSA public key. The selected profile supplies
the virtual addresses and lengths of the DER blob and XOR mask. `Elf64Image` maps these virtual
addresses only through file-backed `PT_LOAD` segments.

The protected rootfs consists of a fixed-size encrypted payload followed by a 256-byte raw RSA
trailer. The decoded trailer has PKCS#1-style `00 01 FF...00` padding, the encrypted-payload
SHA-256, an auxiliary 32-byte field, and a 32-byte stream key. Stock decryption requires the signed
digest to match. Patched-rootfs verification deliberately permits the preserved stock signature to
have a different digest, but still validates its padding and uses the signed stream key.

All currently supported FortiOS 8 builds use the registered `fortios-v8-stream` transform. Their
KSA carry behavior and index shifts differ and live in TOML. The same stateful cipher class handles
one-shot and streaming operations. Top-level `firmware_adapter`, `manifest_strategy`,
`rootfs_envelope.adapter`, `cipher.algorithm`, and optional `license.adapter` are all dispatched
through named registries and validated at profile load time.

## Patch model

Every patch has a label, target, offset, original bytes, and same-length replacement bytes. A patch
is applied only when the original bytes match exactly. Already-patched bytes are accepted for
idempotent low-level use; all other values fail closed. Profile loading rejects empty, overlapping,
negative, or length-changing patches before any firmware is read.

Stable golden SHA-256 values cover:

- every version-specific input binary that is patched;
- every resulting patched binary;
- the stock `flatkc` container; and
- the decompressed patched kernel ELF.

The generated `flatkc_p` container is verified semantically rather than against a profile-level
hash. Its decompressed kernel must be the exact result of applying the guarded profile patches to
the stock kernel and must match the kernel golden. Its total size, gzip offset, normalized 10-byte
gzip header (`FLG=0`, `MTIME=0`, `OS=0xFF`), slot boundary, decompressor-stub layout,
output-length immediate, zero padding, and all bytes outside the slot are also checked. Only the
input-length immediate may follow the actual gzip size. This accepts valid DEFLATE and `XFL`
variation between zlib implementations without accepting a changed kernel, hidden gzip header
metadata, or altered container layout. The actual generated-container hash is still recorded and
enforced by its build manifest.

The generated rootfs intentionally has no fixed golden hash because its authorized key and policy
are environment-specific. It is verified structurally: newc and TAR integrity, expected patch
bytes, patched-binary goldens, account modes, exact rendered payload, safe policy behavior, public
key fingerprint, and absence of private-key material. Its actual gzip, CPIO, and payload hashes are
recorded in the per-build manifest.

## VM-license adapter

A profile may select the `fortios-vm-license-v2` adapter. It does not load a license template or
reuse certificate, key, CMS, or header bytes from another project. A normalized adapter name,
environment UUID bytes, six-character SKU, and optional `CONTRACT` form the complete deterministic
input. Domain-separated HMAC/SHA-256 expansion derives a 32-byte container header, two RSA-prime
candidate streams, the X.509 serial number, and the first plaintext word. The first 16 header bytes
are both the AES-128-CBC key and IV, matching the FortiOS reader.

FortiOS labels this 32-byte raw-key container path as `self_gen`. The alternative path expects the
same key material to be wrapped with a signature made by the private half of a public key embedded
in FortiOS; that vendor private key is intentionally neither available nor imported. Each supported
profile therefore has one guarded `licvm_is_self_gen` accessor patch that clears only this runtime
classification. It does not replace the parser or force `licVM_IsLicensed`: the container, TLVs,
identity, certificate/key pair, contract, model, and resource-limit derivation still have to pass
their native paths.

The adapter derives a 2048-bit RSA key with exponent 65537 and builds a minimal self-signed X.509
certificate whose issuer and subject CN both equal the generated device serial. It uses fixed
2020-01-01 through 2099-12-31 UTC validity, SHA256-RSA PKCS#1 v1.5 signing, and an unencrypted
PKCS#1 private-key PEM. The plaintext contains exactly `SERIALNO`, `CERT`, `KEY`, `CREATEDATE`,
`UUID`, and optional `CONTRACT` string TLVs in that order, followed by one terminator and zero AES
padding. The outer file contains exactly one `FGT VM LICENSE` PEM block; v2 omits CMS, `CERT2`, and
`KEY2`.

IDA analysis of all three supported builds shows that FortiOS checks the magic at plaintext offset
4 and begins TLV parsing at offset 12; it does not compare the first 32-bit word. Deriving that word
avoids importing its value from a template. The verifier independently
parses and decrypts the artifact, enforces the exact container/TLV grammar and derived values,
loads and canonically reserializes the certificate and private key, checks the CN, dates, serial,
RSA parameters and key match, verifies the self-signature, and confirms the deterministic private
numbers. It does not call the builder or compare against a rebuilt file.

FortiOS 8.0.1 and 8.0.2 parse each contract record as
`SERVICE:LEVEL:START_DATE:EXPIRY_DATE`, with comma-separated records and dates in
`YYYYMMDD` form. The adapter rejects malformed dates, duplicate service names, invalid levels,
non-printable data, oversized contracts, inconsistent container lengths, and non-zero bytes after
the TLV terminator.

FortiOS 8.0.1 and 8.0.2 apply an EVAL/PG-only SKU allowlist, a platform-UUID comparison, a
certificate-CN/serial comparison, certificate/private-key matching, and a vendor trust-chain
check. The profile bypasses the SKU and platform-UUID gates. Because v2 generates the certificate
CN from the serial, the native CN check remains active. A separate guarded control-flow patch
ignores only the final `X509_verify_cert`/store-error result for the self-signed certificate, after
certificate parsing, CN validation, public/private-key equality, and store-context initialization
have all succeeded. The guarded self-generated-marker patch described above prevents the license
monitor from rejecting the otherwise accepted raw-key form. Encrypted-container parsing, exact TLV
parsing, and SKU-to-resource-limit mapping also remain active, so `FGVMUL` resolves through the
native unlimited model instead of a collection of forced getter return values. The artifact is
deployed to BOOT as `etc/vm.lic`, which FortiOS exposes as `/data/etc/vm.lic` and `/etc/vm.lic` at
runtime.

FortiOS 8.0.0 uses the same license gates, trust-chain behavior, and dated contract grammar. In both 8.0.0 and
8.0.1, however, `licVM_GetUUID` directly executes the VMware backdoor I/O instruction. That faults
under QEMU and other non-VMware hypervisors before the UUID gate can be evaluated. Their profiles
therefore keep one additional, guarded compatibility jump to FortiOS's native `read_sn` routine.
The resulting 16-byte identity is the generated per-environment serial, so it remains stable and
unique for HA while avoiding any forced license/resource getter values.

The contract supplies native subscription metadata; it does not patch the Web/CLI database-upload
handlers, bypass update-package signature verification, synthesize database content, or make a
network-only FortiGuard service available offline.

## Reproducibility and evidence

`BUILD_MANIFEST.json` records the tool and firmware versions, profile, environment ID, client
public-key fingerprint, policy, output names, core fingerprints and artifact sizes and hashes.
It describes a build, not the Git revision or the contents of a source distribution.
Normalized archive metadata, normalized gzip headers, and sorted JSON reduce variation but do not
guarantee identical compressed bytes across zlib implementations or toolchains. Record the
[dependency versions](THIRD_PARTY.md#python-dependency)
and review the [source snapshot](THIRD_PARTY.md#source-review) separately.

## Deployment safety boundary

`disk plan` and `disk apply` are intentionally separate. A plan records the canonical device path,
major/minor identity, size, logical sector size, model, serial, WWN, complete-disk SHA-256,
partition-table type, normalized partition geometry/filesystems/labels, stock fingerprints,
build-manifest hash, environment identity, paths, calculated layout, and intended operations.
The raw `sfdisk --dump` text is retained with recovery metadata but is not hashed into the plan;
formatting differences in equivalent tool output are not disk changes. Schema-1 plans are rejected
and must be recreated.

Apply checks the confirmed device, the reviewed hashes, layout, environment and derived
operations. Plan IDs and timestamps are not independently recomputed. Before the first write,
the backup image and its checksum sidecar must both pass file and directory sync. Rename makes
a file visible; it does not by itself establish persistence. The pair is not a single atomic
transaction and these checks are not a power-loss guarantee.

Automatic recovery is considered only after `disk apply` enters the write phase. A failure
during planning or backup preparation does not trigger a restore. The recovery guard compares
stable whole-disk attributes, not the original partition table or data hash, which may have
changed during the interrupted operation.
It requires at least one original serial or WWN and refuses unknown usage, read-only media,
active mounts or holders, unsafe host paths and failed unmounts. The on-disk metadata must match
the backup fingerprints retained in memory. A second identity and usage check follows the
potentially lengthy content verification. These are point-in-time checks, not an exclusive lock;
keep the device and backup under exclusive administrative control throughout.

Report persistence is outside recovery. A verified operation with an unconfirmed report is a
separate non-retryable outcome. See [failure outcomes](OPERATIONS.md#failure-outcomes).
