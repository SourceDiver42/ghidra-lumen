package lumen.ida;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static lumen.ida.TypeCodes.*;

/**
 * Deserializes IDA's {@code tinfo_t} type strings.
 *
 * Ported from ubcctf/lumina_structs {@code tinfo.py}, which was reversed directly from
 * ida64.dll, cross-checked against williballenthin/python-idb {@code idb/typeinf.py}.
 * Divergences between those two, and the reasoning for which one this follows, are called
 * out at each site.
 *
 * <p><b>What Lumina actually sends.</b> {@code calc_func_metadata} runs
 * {@code replace_ordinal_typerefs} before serializing, so struct, union and enum bodies
 * never cross the wire — they arrive as {@code BT_COMPLEX}/{@code BTMT_TYPEDEF} name
 * references. The inline-body paths below are implemented for completeness and for
 * parsing type strings from other sources, but they are not exercised by Lumina data.
 */
public final class TInfoParser {

    private TInfoParser() {}

    /** Parses one complete type string. */
    public static TInfo parse(byte[] data) throws IOException {
        return parse(new IdaReader(data));
    }

    /** Parses one type from the reader, leaving the cursor after it. */
    public static TInfo parse(IdaReader in) throws IOException {
        TInfo t = new TInfo();
        int typeByte = in.u8();
        t.baseType  = baseTypeOf(typeByte);
        t.flags     = flagsOf(typeByte);
        t.modifiers = modifiersOf(typeByte);

        if (t.baseType <= BT_FLOAT) {
            // Basic types carry nothing but an optional attribute header.
            t.attr = readTypeAttr(in, false);
            return t;
        }

        switch (t.baseType) {
            case BT_PTR:      parsePointer(in, t);  break;
            case BT_ARRAY:    parseArray(in, t);    break;
            case BT_FUNC:     parseFunction(in, t); break;
            case BT_COMPLEX:  parseComplex(in, t);  break;
            case BT_BITFIELD: parseBitfield(in, t); break;
            default:
                throw new IOException("Unsupported base type "
                    + baseTypeName(t.baseType) + " (0x" + Integer.toHexString(typeByte)
                    + ") at offset " + (in.position() - 1));
        }
        return t;
    }

    // -------------------------------------------------------------------------
    // Base type bodies
    // -------------------------------------------------------------------------

    private static void parsePointer(IdaReader in, TInfo t) throws IOException {
        TInfo.PtrData ptr = new TInfo.PtrData();
        // Only closure pointers carry an explicit width byte.
        if (t.flags == BTMT_CLOSURE) {
            int size = in.u8();
            if (size == RESERVED_BYTE) {
                // Width is meaningless here; the type that follows is expected to be BT_FUNC.
                ptr.ptrSize = 0;
            } else {
                ptr.ptrSize = size;
            }
        }
        t.attr = readTypeAttr(in, false);
        ptr.target = parse(in);
        t.ptr = ptr;
    }

    private static void parseArray(IdaReader in, TInfo t) throws IOException {
        TInfo.ArrayData arr = new TInfo.ArrayData();
        if (t.flags == BTMT_NONBASED) {
            arr.base = 0;
            arr.numElements = in.dt();
        } else {
            long[] baseAndCount = in.da();
            arr.base = baseAndCount[0];
            arr.numElements = baseAndCount[1];
        }
        t.attr = readTypeAttr(in, false);
        arr.element = parse(in);
        t.array = arr;
    }

    private static void parseFunction(IdaReader in, TInfo t) throws IOException {
        TInfo.FuncData fn = new TInfo.FuncData();

        int cm = in.u8();
        if (ccOf(cm) == CM_CC_SPOILED) {
            fn.spoiled = readSpoiled(in, cm);
            cm = in.u8();  // the real cm_t follows the spoil record
        }
        fn.cm = cm;
        fn.cc = ccOf(cm);

        t.attr = readTypeAttr(in, false);

        fn.returnType = parse(in);

        boolean special = isSpecialCc(fn.cc);
        if (special && !fn.returnType.isVoid()) {
            fn.returnLoc = ArgLoc.read(in);
        }

        if (fn.cc == CM_CC_VOIDARG) {
            // Explicitly no arguments; nothing further is encoded.
            t.func = fn;
            return;
        }

        int n = in.dt();
        if (n == 0) {
            if (isEllipsisCc(fn.cc)) {
                fn.varArgs = true;
            } else {
                fn.argsUnknown = true;
            }
            t.func = fn;
            return;
        }

        for (int i = 0; i < n; i++) {
            TInfo.FuncArg arg = new TInfo.FuncArg();
            arg.type = parse(in);
            if (special) {
                arg.loc = ArgLoc.read(in);
            }
            // An optional FAH_BYTE-introduced flags field follows the type and argloc.
            // python-idb reads this *before* the type; the IDA SDK's own comment orders it
            // after, and lumina_structs agrees, so that is what we do. If real IDA data
            // ever fails to parse here, this is the first thing to try flipping.
            if (in.peekU8() == FAH_BYTE) {
                in.u8();
                arg.flags = in.de();
            }
            fn.args.add(arg);
        }
        if (isEllipsisCc(fn.cc)) {
            fn.varArgs = true;
        }
        t.func = fn;
    }

    private static TInfo.SpoiledInfo readSpoiled(IdaReader in, int cmByte) throws IOException {
        TInfo.SpoiledInfo sp = new TInfo.SpoiledInfo();
        int regCount = cmByte & 0x0F;

        if (regCount == BFA_FUNC_MARKER) {
            sp.bfa = in.u8();
            if ((sp.bfa & BFA_FUNC_EXT_FORMAT) != 0) {
                // Only the low six bits are the FTI_* flags; the rest is call type and
                // an arglocs-computed marker we do not need.
                sp.ftiFlags = in.de() & 0x3F;
                regCount = in.dt();
            } else {
                regCount = 0;
            }
        }

        for (int i = 0; i < regCount; i++) {
            TInfo.SpoiledReg r = new TInfo.SpoiledReg();
            int b = in.u8();
            if ((b & 0x80) != 0) {
                r.reg = (b == 0xFF) ? in.dt() : (b & 0x7F);
                r.size = in.u8();
            } else {
                r.reg = (b & 0x0F) - 1;
                r.size = (b >> 4) + 1;
            }
            sp.regs.add(r);
        }
        return sp;
    }

    private static void parseComplex(IdaReader in, TInfo t) throws IOException {
        if (t.flags == BTMT_TYPEDEF) {
            t.typedefRef = readOrdinalOrName(in);
            return;
        }

        int n = in.dt();
        if (n == 0) {
            // Forward declaration: a name, and nothing else.
            t.typedefRef = readOrdinalOrName(in);
            t.attr = readTypeAttr(in, true);
            return;
        }
        if (n == HIGH_MEMBER_COUNT_MARKER) {
            n = (int) in.de();
        }

        boolean isEnum = t.flags == BTMT_ENUM;
        // Enums use a tah header; structs and unions use sdacl.
        t.attr = readTypeAttr(in, !isEnum);

        if (isEnum) {
            parseEnumBody(in, t, n);
        } else {
            parseUdtBody(in, t, n);
        }
    }

    private static void parseEnumBody(IdaReader in, TInfo t, int n) throws IOException {
        TInfo.EnumData e = new TInfo.EnumData();
        int bte = in.u8();

        int sizeField = bte & BTE_SIZE_MASK;
        e.width = (sizeField == 0) ? -1 : (1 << (sizeField - 1));
        e.outputStyle = (bte & BTE_OUT_MASK) >> 5;
        e.bitfield = (bte & BTE_BITFIELD) != 0;

        if (e.bitfield) {
            // Bitmask enums encode blocks rather than a flat delta list. IDA does not
            // appear to carry these from IDB into TIL format, so this is untested.
            for (int i = 0; i < n; i++) {
                in.de();                      // mask
                int cnt = in.dt();
                for (int j = 0; j < cnt; j++) {
                    in.de();                  // subarray value
                }
            }
            t.enumData = e;
            return;
        }

        boolean wide = t.attr != null && t.attr.has(TAENUM_64BIT);
        List<Long> values = new ArrayList<>(n);
        long acc = 0;
        for (int i = 0; i < n; i++) {
            // Values are stored as successive deltas, so accumulate as we go.
            long delta = wide ? (in.de() | (in.de() << 32)) : in.de();
            acc += delta;
            values.add(acc);
        }
        e.values = values;
        t.enumData = e;
    }

    private static void parseUdtBody(IdaReader in, TInfo t, int n) throws IOException {
        TInfo.UdtData udt = new TInfo.UdtData();
        udt.union = t.flags == BTMT_UNION;

        int alignPow = n & 0x07;
        udt.align = (alignPow == 0) ? -1 : (1 << (alignPow - 1));
        int memberCount = n >> 3;

        for (int i = 0; i < memberCount; i++) {
            TInfo.UdtMember m = new TInfo.UdtMember();
            m.type = parse(in);
            m.attr = readTypeAttr(in, true);
            udt.members.add(m);
        }
        t.udt = udt;
    }

    private static void parseBitfield(IdaReader in, TInfo t) throws IOException {
        int val = in.dt();
        TInfo.BitfieldData bf = new TInfo.BitfieldData();
        bf.bitSize = val >> 1;
        bf.unsigned = (val & 1) != 0;
        t.bitfield = bf;
    }

    // -------------------------------------------------------------------------
    // Shared pieces
    // -------------------------------------------------------------------------

    /**
     * Reads a complex type's name, which IDA may serialize either literally or as a type
     * ordinal ({@code '#'} followed by a {@code de}).
     *
     * The length prefix is read in both cases but is unused for ordinals.
     */
    private static TInfo.TypedefRef readOrdinalOrName(IdaReader in) throws IOException {
        TInfo.TypedefRef ref = new TInfo.TypedefRef();
        int size = in.dt();
        if (in.peekU8() == '#') {
            in.u8();
            ref.isOrdinal = true;
            ref.name = "#" + in.de();
        } else {
            if (size < 0) {
                throw new IOException("Negative name length " + size + " at offset " + in.position());
            }
            ref.name = new String(in.bytes(size), java.nio.charset.StandardCharsets.UTF_8);
        }
        return ref;
    }

    /**
     * Reads an optional tah (type attribute header) or sdacl block, consuming nothing if
     * the next byte is neither.
     *
     * A tah is the literal byte 0xFE. An sdacl is any byte {@code b} satisfying
     * {@code ((b & ~TYPE_FLAGS_MASK) ^ TYPE_MODIF_MASK) <= BT_VOID}, which is why it may
     * only be probed where the grammar expects one — the same byte values are legal
     * {@code type_t}s elsewhere, and misprobing would desynchronise the stream.
     *
     * @param sdaclAllowed whether the sdacl form is legal at this position
     */
    private static TInfo.TypeAttr readTypeAttr(IdaReader in, boolean sdaclAllowed) throws IOException {
        int b = in.peekU8();
        if (b < 0) {
            return null;
        }
        boolean isTah = b == TAH_BYTE;
        boolean isSdacl = sdaclAllowed && (((b & ~TYPE_FLAGS_MASK) ^ TYPE_MODIF_MASK) <= BT_VOID);
        if (!isTah && !isSdacl) {
            return null;
        }
        in.u8();

        int variableBits = (b & 1) | ((b >> 3) & 6);
        long val;
        if (isTah || variableBits == 0b111) {
            // Little-endian, seven bits per byte, high bit continues.
            val = 0;
            int shift = 0;
            while (true) {
                int c = in.u8();
                val |= ((long) (c & 0x7F)) << shift;
                if ((c & 0x80) == 0) {
                    break;
                }
                shift += 7;
                if (shift > 63) {
                    throw new IOException("Overlong type attribute at offset " + in.position());
                }
            }
        } else {
            // Legacy short form: the variable bits are the value.
            val = variableBits + 1;
        }

        TInfo.TypeAttr attr = new TInfo.TypeAttr();
        attr.value = val;
        if ((val & TAH_HASATTRS) != 0) {
            int count = in.dt();
            for (int i = 0; i < count; i++) {
                TInfo.Attribute a = new TInfo.Attribute();
                a.name = in.pString();
                a.data = in.bytes(in.dt());
                attr.attributes.add(a);
            }
        }
        return attr;
    }
}
