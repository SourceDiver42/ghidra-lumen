# GhidraLumen

A Ghidra extension that pulls and pushes function metadata to/from a
[Lumen](https://github.com/naim94a/lumen) server — an open-source,
self-hosted implementation of IDA Pro's Lumina protocol.

## What it does

- **Pull** — query the server for functions matching your binary's, then apply
  what comes back: names, prototypes, calling conventions, parameter names,
  comments, and stack frame variables.
- **Push** — upload the same, encoded back into IDA's format, so teammates (or
  future sessions) get your prototypes and comments rather than just names.

## Building

You need Ghidra 11.4 or newer and Java 21.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
./gradlew buildExtension    # produces dist/ghidra_<version>_ghidra-lumen.zip
./gradlew test              # runs the parser test suite
```

Or pass the path as a Gradle property:

```bash
./gradlew -PGHIDRA_INSTALL_DIR=/path/to/ghidra buildExtension
```

## Installing

1. In Ghidra: **File → Install Extensions…**
2. Click the **+** button and select the zip from `dist/`.
3. Restart Ghidra and enable the plugin in **File → Configure…**.

## Usage

With a program open, go to **Tools → Lumen**:

| Action | Description |
|--------|-------------|
| Pull Function Names | Query the server for each function and apply the metadata it returns. |
| Push Function Names | Upload each named function's metadata to the server. |
| Settings… | Configure the server connection, and what a pull may apply and a push may publish. |

Default settings target a local Lumen server on port 1234 with TLS and
`guest`/`guest` credentials (matches the Lumen server defaults).

### What a pull applies

Each element can be toggled in **Settings…**, and everything is written with
source type `Imported` so later auto-analysis will not overwrite it.

| Lumina metadata | Ghidra equivalent |
|---|---|
| Function name | Function name |
| Prototype (`MD_TYPE_INFO`) | Return type, parameters, calling convention, varargs |
| Function comment | Plate comment |
| Repeatable function comment | Repeatable comment |
| Instruction comments | EOL comments |
| Repeatable instruction comments | Repeatable comments |
| Anterior / posterior comments | Pre / post comments |
| Frame descriptor (`MD_FRAME_DESC`) | Stack frame local variables |
| Operand representations | *(no equivalent — decoded and logged only)* |

By default a pull will not overwrite anything whose source is **User Defined**,
and skips prototypes IDA marked as auto-generated. Both are settable. IDA 7.5
takes the opposite approach — it hardcodes a no-override flag, so pulled type and
frame data is dropped whenever *any* local data exists — which is why this is a
choice rather than a fixed behaviour.

### What a push publishes

The same table in reverse: `lumen.translate.MetadataExtractor` reads the function
back out of Ghidra and `lumen.ida.MetadataWriter` encodes it into a `func_data`
blob. Each element is toggleable in **Settings…**.

Two deliberate defaults:

- **Prototypes Ghidra's analysers guessed are not published.** They are roughly
  what the puller's own analyser would produce anyway, so they add noise without
  adding information — and they arrive looking like someone checked them. Set
  *Publish prototypes Ghidra's analysers guessed* to override.
- **A prototype that cannot be encoded faithfully is dropped, not approximated.**
  `TInfoWriter` refuses `__usercall` argument locations, inline struct bodies,
  based arrays and type attributes rather than emitting bytes this project cannot
  verify. The function is still pushed with its name, comments and frame, and the
  refusal is logged. Publishing a wrong prototype to a shared server is worse than
  publishing none.

Composite types are published the way IDA publishes them — by name only, since
the protocol cannot carry a struct body. A puller with the same headers loaded
resolves the name; one without gets a correctly sized placeholder.

## Running a Lumen server

See [naim94a/lumen](https://github.com/naim94a/lumen) — Docker is the
easiest path:

```bash
docker compose up
```

The server generates a self-signed TLS certificate. Enable **Trust All
Certs** in the Ghidra Lumen settings to connect without importing it.

### Connecting IDA to it

Useful if you want IDA and Ghidra sharing one server, and needed to reproduce the
fingerprint verification above. IDA 9.x is fussier than the published guides
suggest, so the working recipe:

**Run the server without TLS.** Put a `config.toml` in the mounted `dockershare`
directory with no `[lumina.listeners.tls]` stanza. IDA ≥8.0 refuses to trust a
custom CA — placing `hexrays.crt` in the install directory does not work, and
neither does `SSL_CERT_FILE`, because IDA validates internally rather than through
OpenSSL. Plaintext sidesteps the whole problem.

**Point IDA at it with environment variables, not `ida.cfg`.** `LUMINA_HOST`,
`LUMINA_PORT` and `LUMINA_TLS` are environment variables; putting them in
`ida.cfg` fails with *"Illegal keyword in the configuration file"*, and IDA 9.1's
Lumina dialog has no TLS toggle.

```bash
LUMINA_HOST=127.0.0.1 LUMINA_PORT=1234 LUMINA_TLS=false ida <binary>
```

Credentials are `guest`/`guest` — the server rejects anything else and says so.

**If IDA is sandboxed**, it needs the D-Bus session bus and the keyring socket,
because it stores Lumina credentials in the Secret Service. Without them the
server address never persists, IDA silently keeps using `lumina.hex-rays.com`, and
every error you see is about *that* server rather than yours. The symptom is
*"Saving credentials failed: Could not connect: No such file or directory"*.

Signs you are talking to the right server: the errors change from certificate
complaints to protocol ones, and `docker compose logs lumina` shows your
connections. A TLS client hitting a plaintext listener logs *"request length
exceeded maximum limit"* — the TLS record header read as a frame length.

## Protocol notes

The extension implements the Lumina binary protocol (reverse-engineered from IDA
Pro 7.2+). Protocol version 4 is used in the handshake (IDA 7.x–8.x range), which
receives a plain `RPC_OK` acknowledgement.

### Type translation

`lumen.ida` decodes IDA's serialized `tinfo_t` type strings and the per-function
`func_data` metadata blob; `lumen.translate` maps the result onto Ghidra's
`DataType` and `Function` model. This is a hand port of
[ubcctf/lumina_structs](https://github.com/ubcctf/lumina_structs), which was
reversed directly from ida64.dll, cross-checked against
[python-idb](https://github.com/williballenthin/python-idb).

Two limitations are inherent to the protocol rather than to this implementation:

- **Struct, union and enum bodies are never transmitted.** IDA calls
  `replace_ordinal_typerefs` before serializing, so a prototype referencing
  `FILE *` carries no definition of `FILE`. Unknown names are looked up in the
  program and in every open data type archive; if that fails, a typedef to
  `undefined<N>` is created under `/lumina` so the signature still applies at the
  right width. Load the matching GDT archive before pulling for better results.
- **`__usercall` argument locations cannot be mapped.** IDA's explicit register
  assignments use processor-module register indices with no published mapping to
  Ghidra register names. Such prototypes are applied with Ghidra's own storage
  assignment and a warning, rather than guessing at registers and producing a
  signature that looks authoritative and decompiles wrongly.

### Fingerprints

The fingerprint is what the server keys records on, so it decides what you can find.
Two are available, selected by the **Fingerprint algorithm** setting.

| Id | Matches | Use when |
|---|---|---|
| `normalized-md5` (default) | The same function across builds, **and IDA's own fingerprints** | Almost always |
| `raw-md5` | Byte-identical functions only | Continuity with data pushed before the default changed |

`raw-md5` (`lumen.hash.RawBytesMd5Hasher`) is MD5 over the function's bytes with no
normalisation. Any difference in layout changes a displacement and so changes the
fingerprint, which limits it to analyses of one binary.

`normalized-md5` (`lumen.hash.NormalizedMd5Hasher`) **reproduces IDA's Lumina
fingerprint.** Measured against IDA 9.1 on two binaries pushed from IDA to a local
Lumina server:

| Sample | Result |
|---|---|
| Small x86-64 ELF, 6 functions compared | **6/6** identical |
| 5.6 MB PE32+, 532 functions analysed | **469** identical (88%), `raw-md5` control: **0** |

The `raw-md5` control scoring exactly zero is what rules out coincidence — the
normalisation is doing the work.

The algorithm is

```
MD5(normalised_bytes || mask_bytes)
```

over the **contiguous span** from the function's entry point to its end, including
interior alignment padding — which is *not* the same as Ghidra's `getBody()` address
set. A byte is masked when it belongs to an operand that depends on program layout:
relocations, immediates resolving into program memory, rip-relative displacements,
and calls or branches leaving the function. Kept: registers, small constants, branches
within the function, stack references, and any operand made only of registers.

That last exclusion is easy to miss. Ghidra attaches data references to register
operands — `mov [rax], rcx` carries one on `rcx` — and masking on that basis corrupts
the modrm byte IDA leaves alone. Fixing it moved the PE sample from 451 to 469.

Recorded fingerprints are in `src/test/resources/lumen/hash/ida-fingerprints.json`;
`ghidra_scripts/LumenHashReport.java` re-verifies them on every run and flags
regressions. `LumenHashSolver.java` and `LumenMaskDebug.java` exist for chasing the
remainder: the first tries masking policies against known-correct answers, the second
prints why each operand was or was not masked.

About the remaining ~12%: some are functions IDA never pushed or bounded differently,
which can never match. The rest are genuine masking differences, and they do not share
a single cause — one function examined closely could not be explained by adding or
removing any one operand field. Expect several small rules rather than one insight.

**The collision behaviour comes with it.** On a stripped 467-function C++ binary,
`normalized-md5` yields 424 distinct fingerprints (43 collisions) against `raw-md5`'s 465.
Every collision group inspected turned out to be genuinely duplicated code — compiler
throw-stubs and repeated template instantiations differing only in displacements that
point at the same targets. Since this is IDA's algorithm, IDA has the same property; it
is inherent to normalisation rather than a defect here.

**Both sides must choose the same algorithm.** The protocol has no field describing
which flavour produced a fingerprint — `func_sig_t.version` only distinguishes MD5
from unknown — so a mismatch is silent: you simply find nothing.

`ghidra_scripts/LumenHashReport.java` prints every algorithm's result per function, so
two builds can be diffed to check any future implementation.

### Verification status

The decoders are tested against a golden corpus in
`src/test/resources/lumen/ida/vectors.json`, generated by
`tools/generate_test_vectors.py`, which runs `lumina_structs` over the same bytes.
Regenerate it with:

```bash
pip install construct
git clone https://github.com/ubcctf/lumina_structs
python3 tools/generate_test_vectors.py --lumina-structs .
```

The writers are held to a stronger standard than matching a normalised structure:
every vector is decoded and re-encoded, and the bytes must come back **identical**.
That pins both directions at once. All 14 metadata blobs and 29 of the 30 type
strings round-trip byte for byte; the exception is `__usercall`, which the encoder
refuses by design.

Two headless scripts cover what the unit tests cannot, since neither touches a
`Program`:

```bash
# blob -> Ghidra
/opt/ghidra/support/analyzeHeadless /tmp lumen-test -import /bin/ls \
    -scriptPath $PWD/ghidra_scripts -postScript LumenApplyTest.java

# blob -> Ghidra -> extract -> encode -> decode
/opt/ghidra/support/analyzeHeadless /tmp lumen-test -import /bin/ls \
    -scriptPath $PWD/ghidra_scripts -postScript LumenPushTest.java
```

The second is the one that catches Ghidra-side mistakes the parsers cannot: it
verifies that comments come back off the right code units and that the IDA/Ghidra
stack frame conversion inverts exactly.

`LumenServerRoundTripIT` covers the wire, pushing metadata to a real server and
pulling it back. It skips itself unless a server is listening:

```bash
git clone https://github.com/naim94a/lumen && cd lumen
mkdir -p dockershare && PKCSPASSWD="" docker compose up -d
```

That round trip doubles as an independent check on the encoding, because the
server carries its own metadata decoder written in Rust. After a push, its web
API renders the comments it parsed out of the blob:

```bash
curl http://127.0.0.1:8082/api/funcs/<function-md5>
```

Agreement there means three implementations — this port, `lumina_structs`, and
`lumen` itself — read the same bytes the same way.

So the port is verified against the reference implementation it came from, both
directions against real Ghidra, and the wire format against a real server — but
**not** against IDA itself, which is not installed in this project's development
environment. Until someone runs it against real IDA-authored data, treat IDA
compatibility as unproven.

There are two ways to get that data.

**From IDA directly.** `tools/ida_dump_metadata.py`, run in a licensed IDA on a
binary you also have in Ghidra, writes out every function's fingerprint and
metadata blob.

**From a server other people pushed to.** `LuminaHarvester` pulls raw blobs and
saves them, which needs no IDA licence — only a server holding IDA-authored
records.

```bash
# 1. Ask the server which functions it knows for a binary you have locally.
curl -s http://<server>:8082/api/files/<md5-of-the-binary> \
  | python3 -c 'import json,sys; [print(f["hash"]) for f in json.load(sys.stdin)]' \
  > hashes.txt

# 2. Pull those records and write the blobs out.
java -cp <classpath> lumen.LuminaHarvester <host> <port> hashes.txt harvested/
```

The indirection matters: a server's records are keyed by the fingerprints *IDA*
computed, so querying with hashes from `lumen.hash` returns nothing however much
data the server holds. The fingerprints have to come from the server, which is
what step 1 is for. Load the same binary in Ghidra and those fingerprints line up
with functions you can hash locally — giving the (bytes → hash) pairs the hasher
needs and the blobs the parser needs, from one harvest.

The harvester only ever reads. Pushing test data to a shared server would pollute
it for the people relying on it.

`lumen.abda.nl:1235` is the public community server that would suit this, but it
did not respond when tried — connections to it time out rather than being refused,
on every port including 22, 80 and 443, while arbitrary outbound ports to other
hosts work fine. So it is down or restricted to certain sources, not blocked
locally. Worth retrying; the harvester is ready for it.

Note that the fingerprint, not the decoder, is what gates interoperability. Lookup
*is* the hash: until Ghidra computes the same fingerprint IDA does, an IDA user's
metadata is never returned for your functions no matter how well it would decode.
