# Third-party assets

The following three binary assets are tracked under `fortigate_patcher/resources/binaries/`.
The resource loader checks each asset against its SHA-256 in
`fortigate_patcher/firmware/resources.py` when it reads the file.

| Asset | Version/source description | SHA-256 | License/provenance |
| --- | --- | --- | --- |
| `busybox` | BusyBox 1.35.0, static x86-64 build | `6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348` | BusyBox is GPL-2.0-only; source and license: <https://busybox.net/downloads/> |
| `dropbearmulti` | Dropbear 2024.86, static x86-64 multi-call build | `3694a76d5a4ecc7fb67e277342a5385be480b282c6389ecdabf8f6e26264f7e2` | MIT-style Dropbear license; source and license: <https://matt.ucc.asn.au/dropbear/dropbear.html> |
| `gdb-runtime.tar.xz` | self-contained GNU GDB/GDBServer runtime for x86-64, including Python 3.12 runtime dependencies | `b706f527a529963aef42da46932d97b9189c41c2565b56804718783d70fd0b45` | Component licenses and package provenance are embedded below `fortigdb/licenses/` and in `fortigdb/MANIFEST.json` |

The debugger runtime's `gdbserver.real` includes the documented
`fortios-4.19-x86-debug-register-eperm` compatibility patch at file offset `0x52690`, replacing
eight bytes with `41833c2402733290`. Both the binary bytes and embedded manifest record are checked.

The debugger archive omits Python bytecode caches to avoid exposing build-host paths. The
archive includes Python sources and records the omission in its manifest.

## Python dependency

The Python Cryptographic Authority maintains [cryptography](https://github.com/pyca/cryptography)
under the Apache-2.0 or BSD-3-Clause license. The project declares a minimum version in
[requirements.txt](../requirements.txt), not a lockfile or upper bound. For reproducibility,
record the exact Python and package versions used for each reviewed build.

## Restricted inputs

Stock FortiOS media is **not included in a Git checkout**. The profiles contain firmware hashes,
not firmware bytes. Fortinet product names and firmware belong to their respective owners.

## Source review

Review the exact snapshot being shared, not the working directory. Ignore rules do not
remove tracked files, Git history or files copied into an archive outside Git.

1. Check the file list against the intended scope. Exclude private media, licenses,
   credentials, environments, backups, local test data and working outputs.
2. Verify each included binary against the inventory. If an asset changes, review its source,
   license, notices and digest together. Keep the inventory and loader pins in sync.
3. Retain the corresponding source and notices required by each license. Withhold any asset
   whose redistribution rights are unclear.
4. Record the revision or snapshot digest, the checks performed, their results and any skips.
   A commit ID alone does not identify a snapshot containing uncommitted changes.
