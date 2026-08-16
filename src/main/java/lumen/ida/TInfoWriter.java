package lumen.ida;

import static lumen.ida.TypeCodes.*;

/**
 * Serializes a {@link TInfo} back into an IDA type string — the inverse of
 * {@link TInfoParser}.
 *
 * <p><b>Deliberately partial.</b> This covers everything the Ghidra side can produce and
 * everything Lumina actually transmits: primitives, pointers, arrays, function prototypes,
 * bitfields, and named references to complex types. Constructs that only appear in type
 * strings from other sources — inline struct/union/enum bodies, {@code __usercall} argument
 * locations, spoiled-register records, based arrays, type attributes — throw
 * {@link UnsupportedTypeException} rather than emitting bytes this project cannot verify.
 *
 * <p>That is a real constraint rather than a shortcut. A wrong encoding here would be
 * pushed to a shared server and silently corrupt other people's databases, which is worse
 * than refusing to encode. If you need to re-push a blob that came from a pull, resend the
 * original bytes instead of decoding and re-encoding it.
 */
public final class TInfoWriter {

    private TInfoWriter() {}

    /** Thrown when a type uses a construct this writer will not emit. */
    public static class UnsupportedTypeException extends RuntimeException {
        public UnsupportedTypeException(String message) {
            super(message);
        }
    }

    /** Serializes one type string. */
    public static byte[] write(TInfo type) {
        IdaWriter w = new IdaWriter();
        write(w, type);
        return w.toByteArray();
    }

    /** Appends one type to an existing writer. */
    public static void write(IdaWriter w, TInfo t) {
        if (t == null) {
            throw new UnsupportedTypeException("null type");
        }
        if (t.attr != null) {
            // Attributes round-trip ambiguously: the sdacl short form and the tah long form
            // decode to the same value but not to the same bytes, so re-encoding could
            // change the blob. Refuse rather than guess.
            throw new UnsupportedTypeException(
                "type attributes are not encodable (" + t.attr + ")");
        }
        if (t.unparsed != null && t.unparsed.length > 0) {
            throw new UnsupportedTypeException(
                "type carries " + t.unparsed.length + " undecoded bytes");
        }

        w.u8(typeByte(t));

        switch (t.baseType) {
            case BT_PTR:      writePointer(w, t);  break;
            case BT_ARRAY:    writeArray(w, t);    break;
            case BT_FUNC:     writeFunction(w, t); break;
            case BT_COMPLEX:  writeComplex(w, t);  break;
            case BT_BITFIELD: writeBitfield(w, t); break;
            default:
                if (t.baseType > BT_FLOAT) {
                    throw new UnsupportedTypeException(
                        "cannot encode base type " + baseTypeName(t.baseType));
                }
                // Primitives are the type byte and nothing else.
                break;
        }
    }

    private static int typeByte(TInfo t) {
        return (t.baseType & TYPE_BASE_MASK)
             | ((t.flags & 0x03) << 4)
             | ((t.modifiers & 0x03) << 6);
    }

    // -------------------------------------------------------------------------

    private static void writePointer(IdaWriter w, TInfo t) {
        TInfo.PtrData p = t.ptr;
        if (p == null || p.target == null) {
            throw new UnsupportedTypeException("pointer with no target type");
        }
        if (t.flags == BTMT_CLOSURE) {
            // Only closures carry an explicit width byte.
            w.u8(p.ptrSize == 0 ? RESERVED_BYTE : p.ptrSize);
        }
        write(w, p.target);
    }

    private static void writeArray(IdaWriter w, TInfo t) {
        TInfo.ArrayData a = t.array;
        if (a == null || a.element == null) {
            throw new UnsupportedTypeException("array with no element type");
        }
        if (t.flags != BTMT_NONBASED) {
            // The based form uses `da`, whose two reference implementations disagree on
            // how the element count is packed. Encoding it would be guessing.
            throw new UnsupportedTypeException(
                "based arrays are not encodable (base=" + a.base + ")");
        }
        if (a.numElements < 0 || a.numElements > 0xFFFE) {
            throw new UnsupportedTypeException("array count out of dt range: " + a.numElements);
        }
        w.dt((int) a.numElements);
        write(w, a.element);
    }

    private static void writeFunction(IdaWriter w, TInfo t) {
        TInfo.FuncData f = t.func;
        if (f == null || f.returnType == null) {
            throw new UnsupportedTypeException("function with no return type");
        }
        if (f.spoiled != null) {
            throw new UnsupportedTypeException("spoiled-register records are not encodable");
        }
        if (isSpecialCc(f.cc)) {
            throw new UnsupportedTypeException(
                "argument locations are not encodable (" + ccName(f.cc) + ")");
        }
        if (f.returnLoc != null) {
            throw new UnsupportedTypeException("explicit return location is not encodable");
        }

        w.u8(f.cm);
        write(w, f.returnType);

        if (f.cc == CM_CC_VOIDARG) {
            // Encodes "no arguments" by itself; no list follows.
            if (!f.args.isEmpty()) {
                throw new UnsupportedTypeException(
                    "CM_CC_VOIDARG cannot carry " + f.args.size() + " arguments");
            }
            return;
        }

        if (f.argsUnknown) {
            if (!f.args.isEmpty()) {
                throw new UnsupportedTypeException("argsUnknown set alongside an argument list");
            }
            w.dt(0);
            return;
        }
        if (f.args.isEmpty() && f.varArgs) {
            // A bare ellipsis under CM_CC_ELLIPSIS is also a zero-length list.
            w.dt(0);
            return;
        }

        w.dt(f.args.size());
        for (TInfo.FuncArg arg : f.args) {
            if (arg.loc != null && !arg.loc.isNone()) {
                throw new UnsupportedTypeException("per-argument locations are not encodable");
            }
            write(w, arg.type);
            if (arg.flags != 0) {
                w.u8(FAH_BYTE);
                w.de(arg.flags);
            }
        }
    }

    private static void writeComplex(IdaWriter w, TInfo t) {
        if (t.flags != BTMT_TYPEDEF) {
            throw new UnsupportedTypeException(
                "inline struct/union/enum bodies are not encodable — Lumina transmits "
                    + "complex types by name only");
        }
        TInfo.TypedefRef ref = t.typedefRef;
        if (ref == null || ref.name == null) {
            throw new UnsupportedTypeException("named type reference with no name");
        }
        if (ref.isOrdinal) {
            // An ordinal is meaningless outside the IDB that produced it; IDA itself calls
            // replace_ordinal_typerefs before pushing, so this should never arise.
            throw new UnsupportedTypeException(
                "ordinal type references are not encodable (" + ref.name + ")");
        }
        w.pString(ref.name);
    }

    private static void writeBitfield(IdaWriter w, TInfo t) {
        TInfo.BitfieldData b = t.bitfield;
        if (b == null) {
            throw new UnsupportedTypeException("bitfield with no payload");
        }
        w.dt((b.bitSize << 1) | (b.unsigned ? 1 : 0));
    }
}
