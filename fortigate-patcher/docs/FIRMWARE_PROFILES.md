# Firmware profile guide

The registry reads TOML files from `fortigate_patcher/profiles/`. It validates schema version
2 and requires unique `profile_id` values. The repository names each file `<profile_id>.toml`;
the ID comes from the file contents, not the filename.

## Schema

The snippets below show parts of a profile, not a complete TOML document. The top-level
fields identify the build and select generic strategies:

```toml
schema_version = 2
profile_id = "fortios-8.0.1-build0245"
fortios_version = "8.0.1"
build = "0245"
firmware_adapter = "fortios-v8-vm64"
manifest_strategy = "filechecksum" # or "db"
```

`rootfs_envelope` records the adapter and kernel virtual addresses for the encoded public key.
`cipher` selects a registered transform and its data parameters. `outputs` defines distinct names
that must not collide with stock files or with each other. `grub.kernel_args` must be a non-empty
single-line printable ASCII string and is validated before rendering GRUB config. Profile loading
rejects unknown keys in both top-level and nested tables (including `target` on `kernel_patches`),
requires `bin/init` in both `invariants.original` and `invariants.patched`, verifies every selected
adapter against its runtime registry, and validates `license.contract` syntax immediately on load.

`license` is optional. When present, it selects a deterministic per-environment VM-license adapter,
the BOOT-relative deployment path, and a six-character SKU prefix:

```toml
[license]
adapter = "fortios-vm-license-v2"
output = "etc/vm.lic"
sku = "FGVMUL"
contract = "AVDB:1:20200101:20991231,NIDS:1:20200101:20991231"
```

The current adapter deterministically generates a 32-byte header, RSA-2048 private key,
self-signed certificate, serial, UUID, and optional `CONTRACT` from the normalized license spec and
environment UUID. It emits one `FGT VM LICENSE` block and does not consume a template or emit CMS,
`CERT2`, or `KEY2`. FortiOS marks the raw 32-byte header path as self-generated, so every compatible
profile must carry a guarded `licvm_is_self_gen` accessor patch; generating the alternative wrapped
header would require a vendor private key and is not an adapter input. `FGVMUL` selects FortiOS's
native unlimited CPU and memory model. The output path must be normalized, relative, and distinct
from stock and other generated firmware artifacts.

For FortiOS 8.0.1 and 8.0.2, one contract entry is
`SERVICE:LEVEL:START_DATE:EXPIRY_DATE`. Entries are comma-separated, service names are
unique four-character uppercase identifiers, level is 1-5, dates use `YYYYMMDD`, and expiry must be
after the start date. The 8.0.1 and 8.0.2 profiles declare the local
AV/IPS/Web-filtering/application-control, DLP, antispam, IoT, industrial, outbreak,
security-rating, and SD-WAN services. They deliberately omit cloud-only services that still
require their real remote backends.

IDA analysis confirms that FortiOS 8.0.0 uses the same four-field contract grammar. The 8.0.0 and
8.0.1 profiles also redirect the VMware-only `licVM_GetUUID` entry to the native `read_sn` helper
so QEMU does not fault on the VMware backdoor I/O instruction. This compatibility patch is
version-specific; do not copy it to a profile whose UUID implementation is portable.

`stock.files` is the complete copy whitelist and SHA-256 set. It must include `flatkc` and
`rootfs.gz`. No undeclared file is copied into a build.

`invariants.original` and `invariants.patched` contain stable binary goldens. The invariant table
also includes `patched_kernel_sha256`. A generated `flatkc_p` has no profile-level container hash:
compatible zlib implementations can produce different DEFLATE bytes for the same kernel. The
verifier instead requires the exact profile-derived kernel, a normalized 10-byte gzip header
(`FLG=0`, `MTIME=0`, `OS=0xFF`), the stock slot and stub layout, zero-filled unused slot bytes,
and no changes outside the slot except its input-length immediate. The actual `flatkc_p` SHA-256
remains bound to its build manifest. Generated rootfs hashes likewise do not belong in the profile
because environment public keys and policy are build inputs.

Patches use repeated tables:

```toml
[[userland_patches]]
target = "sbin/init"
label = "early init handoff"
offset = 0x1b6c
expected = "2f62696e2f696e697400"
replacement = "2f62696e2f77696e6900"

[[kernel_patches]]
label = "P2_initrd_integrity"
offset = 0x19117cb
expected = "74"
replacement = "eb"
```

Offsets are file offsets in the selected target. Expected and replacement values are hexadecimal
and must have equal non-zero length. Patch ranges for one target may not overlap.

## Adding a build that uses existing formats

1. Copy a nearby profile and give it a unique exact ID.
2. Record a complete stock whitelist from trusted original media.
3. Select the existing manifest, rootfs-envelope, firmware, and cipher strategies.
4. Locate each patch independently and record its original bytes.
5. Produce the patched per-binary and kernel ELF golden hashes, then confirm the semantic flatkc
   verifier accepts the generated container and rejects slot, stub, padding, and outside-slot
   corruption.
6. For a license-enabled build, use IDA to confirm the SKU, UUID, certificate-CN, public/private-key,
   trust-chain, and self-generated-marker gates, plus contract grammar, date semantics, header size,
   and container-length handling for that exact binary; do not copy offsets or contract syntax from
   another build.
7. Validate profile loading, cipher vectors, original-byte rejection, license round trips, and
   golden hashes.
8. Build twice with the same environment and policy and compare every output byte.
9. Perform static verification and an authorized isolated boot test.

Never reuse a short version selector when multiple builds share that version; the registry will
make the short selector ambiguous and require the exact profile ID.

## Adding a genuinely new format

Add one typed adapter and register its stable name. Keep version detection and addresses in TOML.
Examples of adapter boundaries are the protected-rootfs envelope, stock-manifest validation,
cipher construction, firmware kernel container, and VM-license format. Do not fork the application
build workflow.
