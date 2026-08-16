"""
Dumps IDA's own Lumina metadata, fingerprints and function bytes to JSON.

Run inside IDA on any binary. The output is the ground truth this project has never had:
its parsers are verified against a reimplementation of IDA rather than against IDA, and its
fingerprint algorithm is unverified entirely.

    IDA: File -> Script file... -> ida_dump_metadata.py
    writes <idb name>.lumina.json next to the database

The dump is deliberately self-contained — it includes each function's raw bytes, so hashing
algorithms can be developed and tested against IDA's fingerprints without needing the
original binary or a Ghidra database.

Nothing is sent anywhere. It only writes a local file, and never pushes to a server.

If something is unavailable in your IDA version, the script says so and still writes
whatever it managed to collect. The report it prints at the end is worth pasting back even
if the dump is empty — it identifies the API surface for a fix.
"""

import json
import os
import traceback

import idaapi
import idautils
import idc

# --- tunables ---------------------------------------------------------------

MAX_FUNCTIONS = 0        # 0 = no limit
MAX_FUNC_BYTES = 8192    # skip dumping bytes for functions larger than this
INCLUDE_BYTES = True     # set False for a much smaller file (loses fingerprint research)

# ----------------------------------------------------------------------------

notes = []


def note(msg):
    print("[lumina-dump] %s" % msg)
    notes.append(msg)


def _first_attr(obj, names):
    """Returns (name, value) for the first attribute that exists and is non-empty."""
    for n in names:
        if hasattr(obj, n):
            try:
                v = getattr(obj, n)
            except Exception:
                continue
            if v is not None:
                return n, v
    return None, None


def _as_hex(value):
    """Coerces IDA's various byte-ish return types to a hex string."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    # Some builds hand back a wrapper with a .data or a buffer protocol.
    for attr in ("data", "bytes"):
        if hasattr(value, attr):
            try:
                return bytes(getattr(value, attr)).hex()
            except Exception:
                pass
    try:
        return bytes(value).hex()
    except Exception:
        return ""


def get_chunks(ea):
    """idautils.Chunks yields (start, end) tuples, not objects."""
    out = []
    try:
        for c in idautils.Chunks(ea):
            if isinstance(c, tuple):
                out.append({"start": c[0], "end": c[1]})
            else:  # defensive: some builds may return an object
                out.append({"start": getattr(c, "start_ea", 0),
                            "end": getattr(c, "end_ea", 0)})
    except Exception as exc:
        note("Chunks(%#x) failed: %s" % (ea, exc))
    return out


def get_func_bytes(chunks):
    """Raw bytes of every chunk, concatenated in address order."""
    import ida_bytes
    blob = b""
    for c in sorted(chunks, key=lambda c: c["start"]):
        size = c["end"] - c["start"]
        if size <= 0 or size > MAX_FUNC_BYTES:
            return None
        data = ida_bytes.get_bytes(c["start"], size)
        if data is None:
            return None
        blob += data
        if len(blob) > MAX_FUNC_BYTES:
            return None
    return blob


def probe_lumina():
    """Works out how to reach calc_func_metadata in this IDA version."""
    try:
        import ida_lumina
    except ImportError:
        note("ida_lumina is not importable. Lumina needs a licensed IDA; IDA Free lacks it.")
        return None, None

    fn = getattr(ida_lumina, "calc_func_metadata", None)
    if fn is None:
        names = [n for n in dir(ida_lumina) if "metadata" in n.lower() or "func" in n.lower()]
        note("ida_lumina has no calc_func_metadata. Candidates: %s" % names)
        return ida_lumina, None

    ctor = getattr(ida_lumina, "func_info_t", None)
    if ctor is None:
        note("ida_lumina has no func_info_t. Members: %s"
             % [n for n in dir(ida_lumina) if not n.startswith("_")])
        return ida_lumina, None
    return ida_lumina, fn


def main():
    idaapi.auto_wait()

    ida_lumina, calc = probe_lumina()

    functions = []
    skipped = 0
    field_report = None

    eas = list(idautils.Functions())
    if MAX_FUNCTIONS:
        eas = eas[:MAX_FUNCTIONS]
    note("walking %d functions" % len(eas))

    import ida_funcs

    for ea in eas:
        try:
            func = ida_funcs.get_func(ea)
            if func is None:
                skipped += 1
                continue

            chunks = get_chunks(ea)
            record = {
                "name": idc.get_func_name(ea),
                "ea": ea,
                "start_ea": func.start_ea,
                "end_ea": func.end_ea,
                "chunks": chunks,
                "flags": int(getattr(func, "flags", 0)),
            }

            if INCLUDE_BYTES:
                raw = get_func_bytes(chunks)
                if raw is not None:
                    record["bytes"] = raw.hex()

            if calc is not None:
                info = ida_lumina.func_info_t()
                ok = calc(info, func)
                if ok:
                    sig_name, sig = _first_attr(
                        info, ["signature", "sig", "pattern", "mb_hash", "hash"])
                    md_name, md = _first_attr(
                        info, ["metadata", "md", "func_data", "data"])

                    if field_report is None:
                        field_report = {
                            "func_info_t attributes": [
                                n for n in dir(info) if not n.startswith("_")],
                            "signature field": sig_name,
                            "metadata field": md_name,
                        }
                        note("func_info_t: signature=%s metadata=%s" % (sig_name, md_name))

                    record["signature"] = _as_hex(sig)
                    record["metadata"] = _as_hex(md)

                    # func_size is a separate protocol field; capture whatever IDA used.
                    for n in ("func_size", "size", "length"):
                        if hasattr(info, n):
                            try:
                                record["func_size"] = int(getattr(info, n))
                                break
                            except Exception:
                                pass

            functions.append(record)
        except Exception as exc:
            skipped += 1
            if skipped < 5:
                note("function %#x failed: %s" % (ea, exc))
                traceback.print_exc()

    with_sig = sum(1 for f in functions if f.get("signature"))
    with_md = sum(1 for f in functions if f.get("metadata"))

    import ida_nalt
    try:
        md5 = ida_nalt.retrieve_input_file_md5()
        md5 = md5.hex() if isinstance(md5, (bytes, bytearray)) else str(md5)
    except Exception:
        md5 = ""

    try:
        procname = idaapi.inf_get_procname()
    except Exception:
        try:
            procname = idaapi.get_inf_structure().procname
        except Exception:
            procname = "?"

    try:
        is64 = bool(idaapi.inf_is_64bit())
    except Exception:
        is64 = None

    out = {
        "input_file": ida_nalt.get_input_file_path(),
        "input_md5": md5,
        "ida_version": idaapi.get_kernel_version(),
        "procname": procname,
        "is_64bit": is64,
        "counts": {
            "functions": len(functions),
            "with_signature": with_sig,
            "with_metadata": with_md,
            "skipped": skipped,
        },
        "field_report": field_report,
        "notes": notes,
        "functions": functions,
    }

    path = idc.get_idb_path() or ida_nalt.get_input_file_path()
    dest = os.path.splitext(path)[0] + ".lumina.json"
    with open(dest, "w") as fh:
        json.dump(out, fh, indent=1)

    print("")
    print("=" * 70)
    print("wrote %s" % dest)
    print("  functions      : %d" % len(functions))
    print("  with fingerprint: %d" % with_sig)
    print("  with metadata   : %d" % with_md)
    print("  skipped         : %d" % skipped)
    if not with_sig:
        print("")
        print("  No fingerprints were produced. Paste the notes above back —")
        print("  they identify which part of the ida_lumina API to target.")
    print("=" * 70)


if __name__ == "__main__":
    main()
