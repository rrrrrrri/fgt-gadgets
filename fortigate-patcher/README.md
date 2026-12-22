# FortiGate Patcher

FortiGate Patcher is a research toolkit for FortiGate VM firmware. It checks stock images
against a build-specific profile, prepares and verifies artifacts, and records their hashes
in a build manifest. Use it only in an authorized, isolated lab, not in production.

The repository contains profiles for these FortiOS VM builds:

- FortiOS 8.0.0 build0167 (ESXi OVA)
- FortiOS 8.0.1 build0245 (ESXi OVA)
- FortiOS 8.0.2 build0251 (ESXi OVA)
- FortiOS 8.0.3 build0253 (KVM)

## Requirements

The launcher requires Python 3.11 or newer. Linux host operations support Debian/Ubuntu-family
and RHEL-family distributions (including RHEL, Oracle Linux, Rocky Linux, AlmaLinux, CentOS, and
Fedora); other operating systems are unsupported. Before running other commands on a target Linux
host, run the root preflight check:

```bash
sudo ./fortigate-patcher host check
```

Additional Python dependencies and system utilities vary by operation; see
[host requirements](docs/OPERATIONS.md#host-requirements) and
[host preflight check](docs/OPERATIONS.md#host-preflight-check).

## Usage

Run the examples from the `fortigate-patcher/` directory. The launcher imports the adjacent
`fortigate_patcher/` package directly.

```bash
./fortigate-patcher profile list
```

Inspect a profile:

```console
./fortigate-patcher profile show fortios-8.0.1-build0245
```

Decrypt rootfs:

```bash
./fortigate-patcher rootfs decrypt \
  --profile fortios-8.0.1-build0245 \
  --flatkc /path/to/BOOT/flatkc \
  --rootfs /path/to/BOOT/rootfs.gz \
  --output "$HOME/fortigate-work/rootfs.plain.gz"
```

Build and verify a decoupled image. If no `--environment-dir` is supplied, a UUID-named
environment and Ed25519 client key are created below
`~/.local/share/fortigate-patcher/environments/`. For a license-enabled profile, the same
environment UUID also deterministically selects the complete VM-license artifact, serial number,
and license UUID. Reusing an environment therefore reuses both SSH and VM identity; use separate
environment directories for HA members.

```bash
./fortigate-patcher image build \
  --profile fortios-8.0.1-build0245 \
  --boot-dir /path/to/mounted/BOOT \
  --output-dir "$HOME/fortigate-work/image"

./fortigate-patcher image verify \
  --profile fortios-8.0.1-build0245 \
  --directory "$HOME/fortigate-work/image"
```

`image build` prints the environment directory and client private-key **path**. `image verify` reports the environment ID and public-key fingerprint. Protect both
the [environment directory](docs/SECURITY.md#credential-lifecycle) and any saved output.

Disk operations require root privileges. [Planning](docs/OPERATIONS.md#disk-plan) reads the
target disk without writing it, but creates files on the host, including `deployment-plan.json`.

`disk apply` revalidates the complete disk hash, identity, size, sector size, normalized DOS
partition layout, stock files, build manifest, planned operations, and environment. It creates and
verifies a compressed full-disk backup before the first write. Failure to persist either the backup
or its sidecar stops the operation. If directory sync is unsupported, change the backup location.
Automatic recovery requires the same identifiable, writable and unused disk and the original
verified backup. An uncertain check stops recovery for manual review. **Exit status 3 means
the disk operation completed but report persistence was not confirmed. Do not repeat the write.**
See [failure outcomes](docs/OPERATIONS.md#failure-outcomes).

## Quick Start

This example refers to a FortiGate 8.0.1 build0245 ESXi OVA and a separate Linux host (SP-SYS).

First, complete the installation process and network configuration to ensure that you can access the Web page of FortiGate.

You need to ensure that the network interface has the following configuration (keep `telnet` only
when using Dropbear's default TCP port 23 so FortiOS permits inbound port 23 traffic; omit it if
you configure a different SSH port in policy):

```
set allowaccess ping https ssh telnet
```

Shut down the FortiGate VM before attaching its disk to SP-SYS. Do not mount its partitions manually.

```bash
# Verify supported Linux OS family, Python/cryptography, and required host tools first
sudo ./fortigate-patcher host check --verbose

# The device name below is an example, not a default. Verify the disk identity independently.
lsblk

# Plan (keep workspace, backup, and environment directories outside the tool repository)
sudo ./fortigate-patcher disk plan \
  --profile fortios-8.0.1-build0245 \
  --device /dev/sdb \
  --workspace /var/tmp/fortigate-work \
  --backup-dir /srv/fortigate-backups \
  --environment-dir /srv/fortigate-environments/lab-vm \
  --verbose
```

**Stop and review the saved plan before allowing any writes.** The next command modifies the disk.

```bash
sudo ./fortigate-patcher disk apply \
  --plan-file /var/tmp/fortigate-work/deployment-plan.json \
  --confirm-device /dev/sdb \
  --verbose
```

Shut down SP-SYS before returning the disk to the FortiGate VM.

Execute the following command on SP-SYS to access the Root Shell:

```bash
ssh -i /srv/fortigate-environments/lab-vm/client_ed25519 root@x.x.x.x -p 23
```

## Documentation

- [Architecture and design](docs/ARCHITECTURE.md)
- [Firmware profile guide](docs/FIRMWARE_PROFILES.md)
- [Operations, backup, recovery, and optional QEMU](docs/OPERATIONS.md)
- [Security model and credential lifecycle](docs/SECURITY.md)
- [Third-party asset provenance](docs/THIRD_PARTY.md)
