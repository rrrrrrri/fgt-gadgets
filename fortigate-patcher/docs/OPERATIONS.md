# Operations guide

Relative paths in the examples start at `fortigate-patcher/`. No `PYTHONPATH` setting is needed.

## Host requirements

Linux host operations support **Debian/Ubuntu-family** (Ubuntu, Debian, Linux Mint, etc.) and
**RHEL-family** (RHEL, Oracle Linux, Rocky Linux, AlmaLinux, CentOS, Fedora, etc.) distributions
only; other operating systems are unsupported.

The host code requires Python 3.11 or newer. License-enabled builds and verification require
`cryptography` 41.0.7 or newer, including when they run as part of `disk plan` or `disk apply`.
[requirements.txt](../requirements.txt) declares this minimum without an artificial upper bound.

System packages and virtual environments can provide different versions. Do not assume
that a particular OS release supplies a compatible package or that a privileged process
shares the invoking user's Python environment.

| Operation | External host commands |
| --- | --- |
| Host preflight check (`host check`) | Verifies OS family, `x86_64`, Python/`cryptography`, core commands, GRUB `i386-pc` modules, and `lsblk` capabilities (optional QEMU with `--with-qemu`) |
| Profile inspection, rootfs decryption, image verification | None beyond the Python environment |
| New environment during image build or disk planning | `ssh-keygen` |
| Disk plan | `lsblk`, `sfdisk`, `blockdev`, `findmnt`, `mount`, `umount` |
| Disk apply | Disk-plan utilities plus `zstd`, `dd`, `blkid`, `e2fsck`, `resize2fs`, `mkfs.ext4`, `partprobe`, `udevadm`, `sync`, and `grub-install` (Debian/Ubuntu) or `grub2-install` (RHEL) with `/usr/lib/grub/i386-pc/modinfo.sh` (`grub-pc-bin` / `grub2-pc-modules`) |
| Manual disk restore | `lsblk`, `blockdev`, `findmnt`, `zstd`, `dd`, `partprobe`, `udevadm` |
| Optional QEMU smoke test | `mke2fs` plus `qemu-system-x86_64` (Debian/Ubuntu) or `/usr/libexec/qemu-kvm` / `qemu-kvm` (RHEL) |

Linux disk operations additionally require:

- an `lsblk` implementation that supports the `MOUNTPOINTS` and `PTTYPE` columns plus JSON tree
  output; and
- an `x86-64` Linux host for `disk apply` when SSH is enabled (host key generation executes the
  bundled static `x86-64` `dropbearmulti` binary).

## Host preflight check

Before running any operation on a Linux host, run the root-only preflight command under the same
`sudo` / Python environment that will execute disk operations:

```console
sudo ./fortigate-patcher host check --verbose
```

Pass `--with-qemu` to treat optional QEMU smoke-test dependencies (`mke2fs` plus
`qemu-system-x86_64` on Debian/Ubuntu or `/usr/libexec/qemu-kvm` / `qemu-kvm` on RHEL)
as required, or `--json` for machine-readable output. The command verifies the OS family, `x86_64`
architecture, Python version and `cryptography` primitives, every required command in `PATH`,
`/usr/lib/grub/i386-pc/modinfo.sh`, and `lsblk` JSON/column support in one pass, printing
distribution-appropriate `apt-get` or `dnf` install suggestions for any missing items. Exit status
is `0` when all required checks pass and `1` otherwise.

Because individual operational subcommands (`disk plan`, `disk apply`, `disk restore`, etc.) do
not repeat the full preflight checklist upfront, running `sudo ./fortigate-patcher host check`
first prevents discovering missing host tools midway through a workflow.

## Progress and diagnostics

Long-running operations remain quiet by default. Pass `--verbose` to `host check`, `rootfs decrypt`, `image
build`, `image verify`, `disk plan`, `disk apply`, `disk restore`, or `qemu smoke` to show:

- elapsed time and the current application stage;
- byte counts and percentages for complete-disk hashing, backup, and restore verification;
- command arguments, exit status and elapsed time for commands run through `SubprocessRunner`; and
- explicit backup, partitioning, deployment, recovery, and QEMU heartbeat messages.

Progress and errors go to stderr; results go to stdout. The progress reporter does not echo
command stdin, but failure messages can include output from external programs. Both streams
can contain local paths, device identifiers and environment metadata. Review and redact them
before sharing. Verbose output is not a complete audit log of all subprocesses.

## Build inputs

Mount or copy the FortiOS BOOT filesystem to a directory. The selected profile validates every
whitelisted file and the stock `.db` or `filechecksum` manifest before decrypting firmware.

```console
./fortigate-patcher image build \
  --profile fortios-8.0.1-build0245 \
  --boot-dir /mnt/fortios-boot \
  --output-dir /var/tmp/fortigate-build \
  --policy examples/safe-policy.toml \
  --environment-dir /srv/fortigate-environments/lab-vm \
  --verbose
```

Reusing an environment preserves the client key and associated identities. It does not
guarantee identical builds. See [credential lifecycle](SECURITY.md#credential-lifecycle)
for the default location and the files to protect.

The BOOT, output and environment directories must not overlap, even without `--replace`.
Replacement accepts an empty directory or a build directory with a valid `BUILD_MANIFEST.json`
and no unmanaged entries or symlinks. The tool verifies the staged build before renaming it
into place. If that rename fails and the output path is vacant, it attempts to restore the
previous directory.

The build keeps stock files unchanged and adds `flatkc_p`, `rootfs_p.gz`,
`boot/grub/grub.cfg`, the pinned debugger runtime when enabled, `etc/vm.lic` when selected by the
profile, and `BUILD_MANIFEST.json`. The CLI prints the derived SKU, serial, and UUID after a
license-enabled build or verification. `profile show` also exposes the exact contract configured
for review.

## Verify

```console
./fortigate-patcher image verify \
  --profile fortios-8.0.1-build0245 \
  --directory /var/tmp/fortigate-build \
  --verbose
```

Verification requires the exact manifest file set, checks every byte count and SHA-256, reruns the
stock-manifest strategy, verifies the exact profile-derived kernel and flatkc slot/stub semantics,
checks userland goldens, decrypts the generated rootfs,
reconstructs its expected policy payload, checks for SSH private keys and verifies the public-key
fingerprint, validates the debugger archive, and checks the exact GRUB configuration. When a VM
license is present, verification independently parses and decrypts its single-block container,
checks every derived field, validates the deterministic RSA key and self-signed certificate, and
requires the manifest environment identity and profile contract. These checks are not a general
secret scan of the working directory or a distribution archive.

## Disk plan

All disk subcommands require root and never invoke `sudo` themselves. The device names in the
examples are placeholders. Verify the physical disk independently before authorizing a write.
Planning and apply require a whole, writable MBR disk with 512-byte logical sectors and
no active mounts or mapped holders. They check for an ext3 partition 1 labeled `FORTIOS`,
an ext3 partition 2 and a third partition. The target must not be the host's running root
disk. Work, environment, backup and plan paths must not reside on the target. Safety and
layout validation run before creating workspace or backup directories.

```console
sudo ./fortigate-patcher disk plan \
  --profile fortios-8.0.1-build0245 \
  --device /dev/sdb \
  --workspace /home/lab/fortios/plan-001 \
  --backup-dir /home/lab/fortios/backups \
  --environment-dir /home/lab/fortios/environments/lab-vm \
  --policy examples/safe-policy.toml \
  --verbose
```

Planning is read-only **on the target disk**. It creates or uses the workspace, backup root
and environment on the host. The default environment path uses the process's home directory
(`Path.home()`), which can differ under `sudo`. The CLI prints a key path, not private key data.

Planning hashes the whole disk before and after the read-only work. It mounts partition 1
and, when reusing it, partition 4 with journal replay disabled for ext3/ext4 (`ro,noload`).
It saves `deployment-plan.json` only after unmounting and checking the disk again. Review
`device`, `layout`, `environment`, `paths` and `operations`. Partition-table comparison uses
`lsblk`'s normalized DOS type and partition geometry rather than the formatting of `sfdisk` text.
The plan is not a backup. Schema-1 plans are not accepted; rerun `disk plan` after upgrading.

## Disk apply

```console
sudo ./fortigate-patcher disk apply \
  --plan-file /home/lab/fortios/plan-001/deployment-plan.json \
  --confirm-device /dev/sdb \
  --verbose
```

Apply checks the whole-disk digest and the reviewed device, layout, environment and operation
constraints. It creates a new directory for the plan ID under the backup root. The directory
contains the following files at different stages:

- the reviewed deployment plan;
- `sfdisk` output;
- targeted `blkid` output;
- the first 4 MiB;
- a complete zstd disk image and its sidecar hashes; and
- a deployment report with public fingerprints, only after the disk operation succeeds.

The backup is accepted only after its decompressed byte count and SHA-256 match the validated
source disk and both the image and its JSON sidecar have been synced, including their directory
entries. An existing file after a failed sync is not proof of durability. If directory sync is
unsupported, use a different backup location and make a new verified backup. On I/O errors or an
unknown result, stop and investigate storage. Do not reuse a partial directory or discard it
until its contents have been reviewed.

If necessary, partition 2 is checked and shrunk, then partition 4 is created as a 256 MiB ext4
filesystem labeled `FGT_PATCH`. When reusing an already-patched disk, both `disk plan` and
`disk apply` fail closed if target partitions still contain stale artifacts for features disabled
by the new policy or profile (such as `FGT_PATCH/gdb-runtime`, `FGT_PATCH/identity`, or
`BOOT/etc/vm.lic`); restore the original disk with `disk restore` before redeploying with a reduced
feature set. The tool copies `flatkc_p` to partition 1 and `rootfs_p.gz`, the expanded debugger
runtime, and environment-specific Dropbear host identity to partition 4. A profile-selected VM
license is copied to partition 1 as `etc/vm.lic` with mode 0600; it appears as `/data/etc/vm.lic`
(and through `/etc`) in FortiOS. BIOS `i386-pc` GRUB is installed to the whole disk using
`grub-install` on Debian/Ubuntu hosts (`boot-patch/grub/grub.cfg`) or `grub2-install` on RHEL-family
hosts (`boot-patch/grub2/grub.cfg`), and any inactive sibling directory from a prior cross-distro
deployment is cleaned up after verification. Each copied file
(`flatkc_p`, `rootfs_p.gz`, `etc/vm.lic`, Dropbear host keys, and `grub.cfg`) is compared by size
and SHA-256, the debugger runtime archive is verified by SHA-256/structure/compatibility patch
before extraction and checked after extraction for required executables plus its `.runtime-sha256`
marker, and the original stock whitelist is checked again.

## Failure outcomes

| Observation | Meaning and response |
| --- | --- |
| Backup verification or persistence failed | No target write was started. Do not treat incomplete files as a recovery set. |
| Automatic recovery withheld | No recovery write was attempted. Keep the backup and check the original error, disk identity and current usage manually. |
| Original disk image restored | The original operation failed. Recovery completed and verified the original disk digest. |
| Recovery also failed | Disk state may be incomplete. Preserve the original and recovery errors and the backup. Stop further writes. |
| Report persistence failed (exit 3) | The operation completed and was verified. Check the report separately; do not repeat the disk operation. |

The other failures in the table return 1, **even if recovery succeeded**. Invalid CLI syntax
returns 2. Exit 3 applies only to a verified deployment whose report could not be reliably saved.

Automatic recovery applies only to failures in the write phase of `disk apply`. A failed
unmount blocks it. The disk must still have the same path, major/minor, size, logical
sector size, model, serial and WWN, with at least a serial or WWN
available. It must be writable, free of mounts and mapped holders, and separate from the host
root and backup storage. These checks run again after verifying the backup. An inaccessible,
replaced or mismatched image or sidecar is not a reason to override a refusal.

## Manual recovery

**A manual restore overwrites the entire target.** It checks the confirmed path and disk size,
but does not compare the serial or WWN to the original disk as automatic recovery does.
Independently confirm the target and the origin of the backup and its JSON sidecar. Matching
hashes do not establish authenticity if both files have been replaced.

```console
sudo ./fortigate-patcher disk restore \
  --backup /home/lab/fortios/backups/PLAN_ID/sdb.img.zst \
  --device /dev/sdb \
  --confirm-device /dev/sdb \
  --verbose
```

Restore checks for the running root disk, read-only media, active mounts or holders, and backup
storage on the target. It does not require a valid partition table. Before writing, it checks
the compressed SHA-256 and verifies the decompressed byte count and SHA-256 against the sidecar.
After writing and flushing, it checks the restored byte count and reads back the whole disk to
verify its SHA-256. It then asks the kernel to refresh the partition table. A refresh failure
does not mean the disk was left untouched.

## Manual boot acceptance

After a successful apply, preserve the plan, build manifest, deployment report, environment
directory, full-disk backup, and boot logs. Attach the disk to the authorized isolated VM and check:

1. GRUB loads `flatkc_p` and `rootfs_p.gz` from the intended partitions.
2. `/init` starts without an integrity failure or kernel panic.
3. The serial output reaches `FGT_PATCHER_ACCOUNT_READY`, `FGT_PATCHER_SSH_READY`, and
   `FGT_PATCHER_READY` for the expected environment UUID.
4. No SSH client private-key contents appear in the console output or saved logs.
5. Password authentication fails and the Dropbear host-key fingerprint matches the deployment
   report and remains stable across reboots.
6. Unsafe Telnet, bind-shell, and reverse-shell services remain absent unless the reviewed policy
   explicitly enabled them.
7. GDB and GDBServer can start and operate against a controlled test process when enabled.
8. For a license-enabled profile, `get system status` shows the printed per-environment serial and
   a valid non-evaluation license; the UL model has no evaluation CPU/memory/policy suffix. For HA,
   confirm the members use different environment directories and different serial numbers.
9. `diagnose debug vm-print-license` lists the profile's contract records with their levels and
   validity dates. The license monitor reports the corresponding local services as entitled rather
   than `no_license`; an offline service may remain pending until its database is installed.
10. Exercise an authorized offline database upload with a genuine FortiOS package. A bad or
    mismatched package must still fail native signature/integrity verification; this tool does not
    patch that boundary.

If any post-write validation fails, shut down the VM, detach and unmount the disk, restore the full
image, and confirm the restored whole-disk SHA-256 before further investigation.

## Optional QEMU smoke test

The direct-kernel smoke test creates isolated generated files and never writes the source build:

```console
./fortigate-patcher qemu smoke \
  --build-dir /var/tmp/fortigate-build \
  --work-dir /var/tmp/fortigate-qemu \
  --verbose
```

It requires `mke2fs` and x86-64 QEMU (`qemu-system-x86_64` on Debian/Ubuntu, or
`/usr/libexec/qemu-kvm` / `qemu-kvm` / `qemu-system-x86_64` on RHEL), boots `flatkc_p` with `rootfs_p.gz`, and fails unless
the kernel reaches `/init` without an integrity error or panic. This check is optional and does not
replace booting the deployed disk in its intended isolated VM. It proves boot and static artifact
integrity, not the final Web UI, resource quota, or HA behavior.
