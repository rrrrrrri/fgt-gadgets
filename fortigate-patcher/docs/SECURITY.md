# Security model

## Trust boundaries

The selected firmware profile is a strict allowlist, not a hint. Stock hashes, embedded manifests,
original patch bytes, patched binary goldens, kernel goldens, semantic flatkc slot/stub checks,
packaged asset hashes, build manifests, deployment plans, and deployed bytes are separate checks.
A failure at any boundary stops the workflow. Generated gzip container bytes are not treated as a
cross-toolchain golden because valid DEFLATE output can vary; their decompressed content, allowed
layout changes, and per-build artifact hash remain enforced.

BusyBox, Dropbear and the debugger runtime are executable third-party inputs. The resource
loader checks pinned hashes; the debugger archive also receives structural and compatibility
checks. These checks do not establish upstream authenticity or redistribution rights. See the
[asset inventory and review requirements](THIRD_PARTY.md).

Disk commands require root privileges and never call `sudo` themselves. They check for the
running root disk, read-only media, active mounts, mapped holders and host paths on the target.
The checks are not an exclusive lock. Keep the device under exclusive control, protect the
plan and backup from changes, and independently verify the target before any write.
[Manual recovery](OPERATIONS.md#manual-recovery) does not establish that the selected disk
is the original device.

## Credential lifecycle

Each environment has a UUID recorded in `environment.json`. The default directory name is the
UUID; an explicitly chosen directory can have a different name. Creation uses the host
`ssh-keygen` to generate an Ed25519 client key and sets the directory mode to 0700. The build
manifest records the environment ID and public-key fingerprint alongside the policy and
artifact metadata, not the client private key.

For a license-enabled profile, the environment UUID also derives the VM license identity:
`SERIALNO = <six-character SKU> + <first ten UUID hex characters in uppercase>`, while the license
UUID is all 32 lowercase hexadecimal characters. Reusing the directory therefore reuses the
license identity; distinct HA members require distinct environment directories. The generated
license is a build artifact, but neither it nor the build tree contains the SSH client private key.
The adapter derives its RSA/X.509 material deterministically and embeds the format-required private
key only inside the encrypted `etc/vm.lic` artifact; it never writes a separate license-key file or
adds license keys to the environment directory. This embedded key is reproducible from public build
inputs and is not an SSH identity or a general authentication secret. Profile contract records are
entitlement metadata rather than secrets. They do not disable the native cryptographic verification
applied to uploaded AV/IPS database packages.

When SSH is enabled, disk apply creates or validates the environment's host keys during
preparation. The private files remain in the environment and are also copied to the target's
`FGT_PATCH/identity/` with mode 0600. Public host fingerprints are recorded in the environment
metadata and deployment report. Protect the environment, the target disk and their backups.

The complete default layout is:

```text
~/.local/share/fortigate-patcher/environments/<uuid>/
├── client_ed25519                     # client private key, 0600
├── client_ed25519.pub                 # client public key, 0644
├── environment.json                   # UUID and public fingerprints, 0600
└── host/
    ├── dropbear_rsa_host_key          # guest host private key, 0600
    ├── dropbear_rsa_host_key.pub      # guest host public key, 0644
    ├── dropbear_ed25519_host_key      # guest host private key, 0600
    └── dropbear_ed25519_host_key.pub  # guest host public key, 0644
```

A new image-only environment has no `host/` directory. A reused environment may already
contain host keys. The client private key stays on the host.

## Default guest policy

The default policy is intentionally narrow:

- key-only Dropbear SSH on TCP port 23;
- password authentication disabled (`-s`) and root password authentication disabled (`-g`);
- locked root password (`!` in shadow);
- no interactive TTY root login;
- GDB and GDBServer binaries available through the verified read-only runtime;
- no Telnet shell;
- no bind shell;
- no reverse shell; and
- no automatic DHCP request unless explicitly enabled for an acceptance environment.

The QEMU acceptance-only policy enables DHCP with `network.interface = "auto"`, which selects the
first non-loopback kernel interface. DHCP remains disabled in the safe default policy.

FortiOS mounts its persistent filesystem at `/data` after the initramfs starts, while `/etc` is a
symlink to `/data/etc`. The guest bootstrap therefore waits for that mount before installing the
locked root account and authorized key. It emits `FGT_PATCHER_ACCOUNT_READY data=/data` only after
the late account overlay succeeds; Dropbear is not started if the overlay fails.

The bootstrap mounts the patch partition under `/mnt` so a FortiOS `/tmp` remount cannot hide it,
and waits for early userspace to settle before starting Dropbear. It emits
`FGT_PATCHER_SSH_READY port=<port>` only after the daemonized Dropbear PID is alive and owns the
listening socket on the configured SSH port. It retries startup failures and supervises the
listener, emitting `FGT_PATCHER_SSH_FAILED` with a status such as `media-unavailable`,
`port-not-dropbear`, or `retry-exhausted` when the listener cannot be established. It then emits
`FGT_PATCHER_READY environment=<uuid>` after startup processing. A failed account overlay or daemon
launch produces `FGT_PATCHER_SSH_FAILED` and a status instead of silently hiding the failure.

## Unsafe features

Telnet, bind-shell and reverse-shell options can expose privileged access. They are disabled
by default. Keep them disabled and isolate the lab from production and untrusted networks.
Treat policies and manifests containing network addresses as private.

## Secret handling rules

- Never place passwords in policy, source, command output, or an automation prompt.
- Never copy an environment directory into a build, remote source bundle, or tool directory.
- Treat generated `etc/vm.lic` files as target-specific research artifacts and do not confuse their
  embedded license-format key material with the separately protected SSH identities.
- Treat full-disk backups as sensitive even when no generated key is embedded in stock firmware.
- Review plans, reports and captured terminal output before sharing. They can reveal host paths,
  disk serials, environment identifiers and fingerprints even when they contain no private keys.
- Check the [actual distribution](THIRD_PARTY.md#source-review) for private keys, passwords,
  tokens and identifying metadata. Ignore rules alone do not sanitize a Git history or archive.
