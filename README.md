# GhidraLumen

A Ghidra extension that pulls and pushes function metadata to/from a
[Lumen](https://github.com/naim94a/lumen) server — an open-source,
self-hosted implementation of IDA Pro's Lumina protocol.

## What it does

- **Pull** — query the server for function names matching your binary's
  functions and automatically rename matched functions in Ghidra.
- **Push** — upload your user-defined function names so teammates (or
  future sessions) can pull them back.

## Building

You need Ghidra installed (10.x recommended) and Java 11+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_10.x
gradle          # produces dist/GhidraLumen_*.zip
```

Or pass the path as a Gradle property:

```bash
gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra
```

## Installing

1. In Ghidra: **File → Install Extensions…**
2. Click the **+** button and select the zip from `dist/`.
3. Restart Ghidra and enable the plugin in **File → Configure…**.

## Usage

With a program open, go to **Tools → Lumen**:

| Action | Description |
|--------|-------------|
| Pull Function Names | Query server for each function; rename auto-generated names (FUN_xxx) that match. |
| Push Function Names | Upload all non-auto-generated function names to the server. |
| Settings… | Configure host, port, TLS, and credentials. |

Default settings target a local Lumen server on port 1234 with TLS and
`guest`/`guest` credentials (matches the Lumen server defaults).

## Running a Lumen server

See [naim94a/lumen](https://github.com/naim94a/lumen) — Docker is the
easiest path:

```bash
docker compose up
```

The server generates a self-signed TLS certificate. Enable **Trust All
Certs** in the Ghidra Lumen settings to connect without importing it.

## Protocol notes

The extension implements the Lumina binary protocol (reverse-engineered
from IDA Pro 7.2+). Protocol version 4 is used in the handshake (IDA
7.x–8.x range), which receives a plain `RPC_OK` acknowledgement.

Function fingerprints are computed as **MD5 of raw function bytes**. This
is consistent across Ghidra sessions but is **not** compatible with IDA
Pro's Lumina fingerprint, so pulled data from IDA will not match Ghidra
functions and vice versa. Matching IDA's normalization algorithm is a
future enhancement.
