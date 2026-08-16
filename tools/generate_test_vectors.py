#!/usr/bin/env python3
"""
Regenerates the golden test corpus in src/test/resources/lumen/ida/vectors.json.

The Java parsers in lumen.ida are a hand port of ubcctf/lumina_structs, which was reversed
directly from ida64.dll. This script runs the Python original over the same bytes and
records what it produced, so the JUnit tests compare the port against the thing it was
ported from rather than against my reading of it.

    pip install construct
    git clone https://github.com/ubcctf/lumina_structs
    python3 tools/generate_test_vectors.py --lumina-structs path/to/lumina_structs-parent

The generated JSON is committed, so running the tests needs neither Python nor a network.

Two caveats worth knowing:

* lumina_structs cannot *build* type strings — TypeInfo._build is a stub — so the tinfo
  vectors are hand-encoded hex and this script only derives the expectations from them.
* A few vectors are marked "manual". Those are inputs the Python reference throws on
  because of bugs in it (an empty argument list under a non-ellipsis convention leaves
  params as None, and the ellipsis path calls TypeInfo.parse on a str). The Java handles
  them, so the expectation is written out by hand and flagged.
"""

import argparse
import json
import os
import sys

# --- type string vectors -----------------------------------------------------
# (name, hex, manual expectation or None)
#
# dt encodes value+1, so a one-byte dt of N is the byte N+1. That is why an argument
# count of 2 appears as 0x03 and a p_string of length 4 as 0x05.

TINFO_CASES = [
    ("int",                     "07", None),
    ("unsigned_int",            "27", None),
    ("signed_int",              "17", None),
    ("char",                    "32", None),
    ("int8",                    "02", None),
    ("uint64",                  "25", None),
    ("int128",                  "06", None),
    ("bool",                    "08", None),
    ("float",                   "09", None),
    ("double",                  "19", None),
    ("long_double",             "29", None),
    ("void",                    "01", None),
    ("const_int",               "47", None),
    ("volatile_int",            "87", None),
    ("ptr_void",                "0a01", None),
    ("ptr_char",                "0a32", None),
    ("ptr_ptr_int",             "0a0a07", None),
    ("array_int_4",             "1b0507", None),
    ("array_char_16",           "1b1132", None),
    ("array_ptr_int_2",         "1b030a07", None),
    ("ptr_to_func",             "0a0c2007", None),
    ("func_cdecl_int_charptr",  "0c300703070a32", None),
    ("func_voidarg",            "0c2007", None),
    ("func_stdcall_void",       "0c500101", {
        # lumina_structs sets params to None here and then fails to build a Container.
        "base": "BT_FUNC", "flags": 0, "mod": 0,
        "cc": "CM_CC_STDCALL",
        "ret": {"base": "BT_VOID", "flags": 0, "mod": 0},
        "args": [], "varargs": False, "argsUnknown": True,
    }),
    ("func_ellipsis",           "0c400701", {
        # lumina_structs calls TypeInfo.parse('\0') on this path, which raises.
        "base": "BT_FUNC", "flags": 0, "mod": 0,
        "cc": "CM_CC_ELLIPSIS",
        "ret": {"base": "BT_INT", "flags": 0, "mod": 0},
        "args": [], "varargs": True, "argsUnknown": False,
    }),
    ("func_usercall",           "0cf00701020702", None),
    ("typedef_FILE",            "3d0546494c45", None),
    ("typedef_size_t",          "3d07735f745f78".replace("735f745f78", "73697a655f74"), None),
    ("bitfield_i32_3",          "2e07", None),
    ("bitfield_u64_5",          "3e0b", None),
]

# --- metadata blob vectors ---------------------------------------------------
# Built with lumina_structs, so these exercise the encoder as well as the decoder.

def metadata_cases(MetadataType):
    return [
        ("func_cmt", [(MetadataType.MD_FUNC_CMT, {"text": "hello world"})]),
        ("func_repcmt", [(MetadataType.MD_FUNC_REPCMT, {"text": "repeat me"})]),
        ("insn_cmt_ascending", [(MetadataType.MD_INSN_CMT, [
            {"offset": 4, "text": "first"},
            {"offset": 9, "text": "second"},
            {"offset": 40, "text": "third"},
        ])]),
        # A backwards step forces the reset escape, the trickiest part of the encoding.
        ("insn_cmt_reset", [(MetadataType.MD_INSN_CMT, [
            {"offset": 10, "text": "a"},
            {"offset": 20, "text": "b"},
            {"offset": 5, "text": "c"},
            {"offset": 7, "text": "d"},
        ])]),
        ("insn_cmt_repeated_reset", [(MetadataType.MD_INSN_CMT, [
            {"offset": 100, "text": "x"},
            {"offset": 1, "text": "y"},
            {"offset": 50, "text": "z"},
            {"offset": 2, "text": "w"},
        ])]),
        ("insn_repcmt", [(MetadataType.MD_INSN_REPCMT, [
            {"offset": 0, "text": "rep0"},
            {"offset": 12, "text": "rep12"},
        ])]),
        ("extra_cmt", [(MetadataType.MD_EXTRA_CMT, [
            {"offset": 0, "anterior": "ante", "posterior": ""},
            {"offset": 16, "anterior": "", "posterior": "post"},
            {"offset": 32, "anterior": "both-a", "posterior": "both-p"},
        ])]),
        ("stkpnts", [(MetadataType.MD_USER_STKPNTS, [
            {"offset": 3, "spd": -8},
            {"offset": 11, "spd": -16},
            {"offset": 20, "spd": 8},
        ])]),
        ("frame_basic", [(MetadataType.MD_FRAME_DESC, {
            "frsize": 0x20, "argsize": 0, "frregs": 8,
            "vars": [
                {"flags": 0x01 | 0x10 | 0x40, "name": "var_8", "type": None, "cmt": None,
                 "repcmt": None, "off": 0x18, "repr": None, "nbytes": 4},
                {"flags": 0x01 | 0x10, "name": "arg_0", "type": None, "cmt": None,
                 "repcmt": None, "off": 0x28, "repr": None, "nbytes": None},
            ]})]),
        ("frame_with_comments", [(MetadataType.MD_FRAME_DESC, {
            "frsize": 0x10, "argsize": 4, "frregs": 4,
            "vars": [
                {"flags": 0x01 | 0x04 | 0x08 | 0x10, "name": "counter", "type": None,
                 "cmt": "loop counter", "repcmt": "shared", "off": 0x0C,
                 "repr": None, "nbytes": None},
            ]})]),
        ("frame_empty", [(MetadataType.MD_FRAME_DESC, {
            "frsize": 0, "argsize": 0, "frregs": 0, "vars": []})]),
        ("oprepr", [(MetadataType.MD_INSN_OPREPRS, [
            {"offset": 6, "flags": 0x05,
             "off1_info": {"target": 0x401000, "base": 0, "tdelta": 0, "flags": 0x10},
             "off2_info": None},
        ])]),
        ("vd_elapsed", [(MetadataType.MD_VD_ELAPSED, {"unk": 1234})]),
        ("multi_chunk", [
            (MetadataType.MD_FUNC_CMT, {"text": "combined"}),
            (MetadataType.MD_INSN_CMT, [{"offset": 4, "text": "note"}]),
            (MetadataType.MD_FRAME_DESC, {
                "frsize": 0x20, "argsize": 0, "frregs": 8,
                "vars": [{"flags": 0x01 | 0x10, "name": "v", "type": None, "cmt": None,
                          "repcmt": None, "off": 0x10, "repr": None, "nbytes": None}]}),
        ]),
    ]


# A hand-assembled MD_TYPE_INFO chunk. lumina_structs cannot build the tinfo half, so this
# one is encoded by hand: key, length, is_auto, the type string, its NUL, then the fields
# string of parameter names.
TYPEINFO_CHUNK_CASES = [
    ("typeinfo_two_named_params",
     "010d" + "00" + "0c3007" + "03" + "07" + "0a32" + "00" + "0261" + "0262",
     {
         "isAuto": False,
         "paramNames": ["a", "b"],
         "prototype": {
             "base": "BT_FUNC", "flags": 0, "mod": 0, "cc": "CM_CC_CDECL",
             "ret": {"base": "BT_INT", "flags": 0, "mod": 0},
             "varargs": False, "argsUnknown": False,
             "args": [
                 {"name": "a", "type": {"base": "BT_INT", "flags": 0, "mod": 0}},
                 {"name": "b", "type": {"base": "BT_PTR", "flags": 0, "mod": 0, "ptrsize": 0,
                                        "target": {"base": "BT_INT8", "flags": 3, "mod": 0}}},
             ],
         },
     }),
    ("typeinfo_auto_no_params",
     "0105" + "01" + "0c2001" + "00",
     {
         "isAuto": True,
         "paramNames": [],
         "prototype": {
             "base": "BT_FUNC", "flags": 0, "mod": 0, "cc": "CM_CC_VOIDARG",
             "ret": {"base": "BT_VOID", "flags": 0, "mod": 0},
             "varargs": False, "argsUnknown": False, "args": [],
         },
     }),
]


def normalize_tinfo(t):
    """lumina_structs Container -> the canonical shape the Java test also produces."""
    td = t["typedef"]
    base = str(td["basetype"])
    out = {
        "base": base,
        "flags": int(td["flags"]) if str(td["flags"]).isdigit() else FLAG_VALUES[str(td["flags"])],
        "mod": MOD_VALUES[str(td["modifiers"])],
    }
    data = t.get("data")
    if base == "BT_PTR":
        out["ptrsize"] = int(data["ptrsize"][0]) if data.get("ptrsize") else 0
        out["target"] = normalize_tinfo(data["type"])
    elif base == "BT_ARRAY":
        out["base_index"] = int(data["base"])
        out["n"] = int(data["num_elems"])
        out["elem"] = normalize_tinfo(data["type"])
    elif base == "BT_FUNC":
        cc = str(data["cc"]["convention"])
        out["cc"] = cc
        out["ret"] = normalize_tinfo(data["rettype"])
        params = data.get("params")
        out["argsUnknown"] = params is None
        out["varargs"] = cc in ("CM_CC_ELLIPSIS", "CM_CC_SPECIALE")
        args = []
        for p in (params or []):
            arg = {"type": normalize_tinfo(p["type"]), "name": None}
            if p.get("argloc") is not None:
                arg["loc"] = normalize_argloc(p["argloc"])
            args.append(arg)
        out["args"] = args
        if data.get("argloc") is not None:
            out["retloc"] = normalize_argloc(data["argloc"])
    elif base == "BT_COMPLEX":
        name = data["name"]
        out["name"] = name
        out["ordinal"] = name.startswith("#")
    elif base == "BT_BITFIELD":
        out["bits"] = int(data["bitsize"])
        out["unsigned"] = bool(data["unsigned"])
    return out


def normalize_argloc(loc):
    kind = str(loc["type"])
    if kind == "ALOC_REG1":
        return "reg%d" % loc["reginfo"]["reg"] + (
            "+%d" % loc["reginfo"]["off"] if loc["reginfo"]["off"] else "")
    if kind == "ALOC_REG2":
        return "reg%d:reg%d" % (loc["reginfo"]["reg1"], loc["reginfo"]["reg2"])
    if kind == "ALOC_STACK":
        return "stack+%d" % loc["stkoff"]
    if kind == "ALOC_RREL":
        return "reg%d[%d]" % (loc["rrel"]["reg"], loc["rrel"]["off"])
    if kind == "ALOC_STATIC":
        return "static@%x" % loc["ea"]
    return "none"


FLAG_VALUES = {}
MOD_VALUES = {}


def build_flag_tables(tinfo_module):
    """Map lumina_structs' symbolic flag names back to their numeric field values."""
    for enum in (tinfo_module.VoidFlags, tinfo_module.IntFlags, tinfo_module.BoolFlags,
                 tinfo_module.FloatFlags, tinfo_module.PtrFlags, tinfo_module.ArrayFlags,
                 tinfo_module.FuncFlags, tinfo_module.ComplexFlags, tinfo_module.BitFieldFlags):
        for name, value in enum.encmapping.items():
            FLAG_VALUES[str(name)] = int(value)
    for name, value in tinfo_module.Modifiers.encmapping.items():
        MOD_VALUES[str(name)] = int(value)


def normalize_metadata(md):
    """lumina_structs metadata chunks -> the canonical shape the Java test produces."""
    out = {
        "funcComment": None, "funcRepeatableComment": None,
        "insnComments": [], "insnRepeatableComments": [], "extraComments": [],
        "stackPoints": [], "operandReprs": [], "frame": None, "vdElapsed": None,
    }
    for chunk in md:
        kind = str(chunk["type"])
        data = chunk["data"]
        if kind == "MD_FUNC_CMT":
            out["funcComment"] = data["text"]
        elif kind == "MD_FUNC_REPCMT":
            out["funcRepeatableComment"] = data["text"]
        elif kind == "MD_INSN_CMT":
            out["insnComments"] = [{"offset": int(c["offset"]), "text": c["text"]} for c in data]
        elif kind == "MD_INSN_REPCMT":
            out["insnRepeatableComments"] = [
                {"offset": int(c["offset"]), "text": c["text"]} for c in data]
        elif kind == "MD_EXTRA_CMT":
            out["extraComments"] = [
                {"offset": int(c["offset"]), "anterior": c["anterior"],
                 "posterior": c["posterior"]} for c in data]
        elif kind == "MD_USER_STKPNTS":
            out["stackPoints"] = [
                {"offset": int(c["offset"]), "spd": int(c["spd"])} for c in data]
        elif kind == "MD_INSN_OPREPRS":
            out["operandReprs"] = [normalize_oprepr(c) for c in data]
        elif kind == "MD_VD_ELAPSED":
            out["vdElapsed"] = int(data["unk"])
        elif kind == "MD_FRAME_DESC":
            out["frame"] = {
                "localSize": int(data["frsize"]),
                "argSize": int(data["argsize"]),
                "savedRegs": int(data["frregs"]),
                "vars": [normalize_framevar(v) for v in data["vars"]],
            }
    return out


def normalize_oprepr(c):
    r = {"offset": int(c["offset"]), "flags": int(c["flags"]),
         "op1": None, "op2": None}
    for key, out_key in (("off1_info", "op1"), ("off2_info", "op2")):
        info = c.get(key)
        if info is not None:
            r[out_key] = {"target": int(info["target"]), "base": int(info["base"]),
                          "tdelta": int(info["tdelta"]), "flags": int(info["flags"])}
    return r


def normalize_framevar(v):
    return {
        "name": v.get("name"),
        "comment": v.get("cmt"),
        "repeatableComment": v.get("repcmt"),
        "offset": int(v["off"]) if v.get("off") is not None else 0,
        "hasOffset": v.get("off") is not None,
        "size": int(v["nbytes"]) if v.get("nbytes") is not None else 0,
        "hasSize": v.get("nbytes") is not None,
        "type": normalize_tinfo(v["type"]["tinfo"]) if v.get("type") else None,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lumina-structs", required=True,
                    help="directory containing the lumina_structs package")
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "src", "test", "resources", "lumen", "ida", "vectors.json"))
    args = ap.parse_args()

    sys.path.insert(0, args.lumina_structs)
    from lumina_structs import tinfo as tinfo_module
    from lumina_structs.tinfo import TypeInfo
    from lumina_structs.metadata import MetadataChunk, MetadataType

    build_flag_tables(tinfo_module)

    vectors = {"tinfo": [], "metadata": [], "typeinfoChunks": []}

    for name, hexstr, manual in TINFO_CASES:
        entry = {"name": name, "hex": hexstr}
        if manual is not None:
            entry["expect"] = manual
            entry["source"] = "manual"
        else:
            entry["expect"] = normalize_tinfo(TypeInfo.parse(bytes.fromhex(hexstr)))
            entry["source"] = "lumina_structs"
        vectors["tinfo"].append(entry)

    for name, chunks in metadata_cases(MetadataType):
        blob = b"".join(MetadataChunk.build({"type": t, "data": d}) for t, d in chunks)
        parsed = [MetadataChunk.parse(MetadataChunk.build({"type": t, "data": d}))
                  for t, d in chunks]
        vectors["metadata"].append({
            "name": name,
            "hex": blob.hex(),
            "expect": normalize_metadata(parsed),
            "source": "lumina_structs",
        })

    for name, hexstr, expect in TYPEINFO_CHUNK_CASES:
        vectors["typeinfoChunks"].append({
            "name": name, "hex": hexstr, "expect": expect, "source": "manual",
        })

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(vectors, f, indent=1, sort_keys=True)
        f.write("\n")

    print("wrote %s: %d tinfo, %d metadata, %d typeinfo chunk vectors" % (
        args.out, len(vectors["tinfo"]), len(vectors["metadata"]),
        len(vectors["typeinfoChunks"])))


if __name__ == "__main__":
    main()
