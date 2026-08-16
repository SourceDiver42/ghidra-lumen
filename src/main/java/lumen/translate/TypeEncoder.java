package lumen.translate;

import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongDoubleDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.VoidDataType;

import lumen.ida.TInfo;
import lumen.ida.TInfoWriter;
import lumen.ida.TypeCodes;

/**
 * Converts a Ghidra {@link DataType} into an IDA {@link TInfo} — the inverse of
 * {@link TypeTranslator}.
 *
 * <p>Composite types are emitted the way IDA itself emits them for Lumina: as a
 * {@code BT_COMPLEX}/{@code BTMT_TYPEDEF} reference carrying only the type's name. The
 * protocol has no way to carry a struct body, so a consumer resolves the name locally or
 * substitutes a placeholder. Pushing the name is strictly better than pushing nothing —
 * anyone with the same headers loaded gets the real type back.
 *
 * <p>Anything that cannot be represented faithfully throws
 * {@link TInfoWriter.UnsupportedTypeException}, so the caller pushes the function without
 * type information rather than publishing a wrong prototype to a shared server.
 */
public final class TypeEncoder {

    /** Guards against a cycle through a self-referential typedef. */
    private static final int MAX_DEPTH = 32;

    private TypeEncoder() {}

    public static TInfo encode(DataType dt) {
        return encode(dt, 0);
    }

    private static TInfo encode(DataType dt, int depth) {
        if (depth > MAX_DEPTH) {
            throw new TInfoWriter.UnsupportedTypeException("type nesting deeper than " + MAX_DEPTH);
        }
        if (dt == null) {
            throw new TInfoWriter.UnsupportedTypeException("null data type");
        }

        if (dt instanceof VoidDataType) {
            return simple(TypeCodes.BT_VOID, 0);
        }
        if (dt instanceof Pointer) {
            return encodePointer((Pointer) dt, depth);
        }
        if (dt instanceof Array) {
            return encodeArray((Array) dt, depth);
        }
        if (dt instanceof FunctionDefinition) {
            return encodeFunctionDefinition((FunctionDefinition) dt, depth);
        }
        if (dt instanceof BooleanDataType) {
            return simple(TypeCodes.BT_BOOL, TypeCodes.BTMT_DEFBOOL);
        }
        if (dt instanceof AbstractFloatDataType) {
            return encodeFloat(dt);
        }
        if (dt instanceof CharDataType) {
            return simple(TypeCodes.BT_INT8, TypeCodes.BTMT_CHAR);
        }
        if (dt instanceof AbstractIntegerDataType) {
            return encodeInteger((AbstractIntegerDataType) dt);
        }
        if (Undefined.isUndefined(dt) || dt == DataType.DEFAULT) {
            return encodeUndefined(dt);
        }
        // TypeDef, Structure, Union and Enum are all carried by name.
        if (dt instanceof TypeDef || dt instanceof Composite || dt instanceof Enum) {
            return named(dt.getName());
        }

        throw new TInfoWriter.UnsupportedTypeException(
            "no IDA encoding for " + dt.getClass().getSimpleName() + " \"" + dt.getName() + "\"");
    }

    // -------------------------------------------------------------------------

    private static TInfo simple(int baseType, int flags) {
        TInfo t = new TInfo();
        t.baseType = baseType;
        t.flags = flags;
        return t;
    }

    /** A complex type referenced by name — how Lumina carries every non-primitive. */
    private static TInfo named(String name) {
        if (name == null || name.isEmpty()) {
            throw new TInfoWriter.UnsupportedTypeException("composite type with no name");
        }
        TInfo t = simple(TypeCodes.BT_COMPLEX, TypeCodes.BTMT_TYPEDEF);
        t.typedefRef = new TInfo.TypedefRef();
        t.typedefRef.name = name;
        return t;
    }

    private static TInfo encodePointer(Pointer p, int depth) {
        DataType target = p.getDataType();
        TInfo t = simple(TypeCodes.BT_PTR, TypeCodes.BTMT_DEFPTR);
        t.ptr = new TInfo.PtrData();
        // A pointer with no target is Ghidra's untyped "pointer"; IDA spells that void *.
        t.ptr.target = (target == null) ? simple(TypeCodes.BT_VOID, 0) : encode(target, depth + 1);
        return t;
    }

    private static TInfo encodeArray(Array a, int depth) {
        int count = a.getNumElements();
        if (count < 0 || count > 0xFFFE) {
            throw new TInfoWriter.UnsupportedTypeException("array of " + count + " elements");
        }
        TInfo t = simple(TypeCodes.BT_ARRAY, TypeCodes.BTMT_NONBASED);
        t.array = new TInfo.ArrayData();
        t.array.numElements = count;
        t.array.base = 0;
        t.array.element = encode(a.getDataType(), depth + 1);
        return t;
    }

    private static TInfo encodeFunctionDefinition(FunctionDefinition fd, int depth) {
        int cc = fromGhidraConvention(fd.getCallingConventionName());
        TInfo t = simple(TypeCodes.BT_FUNC, TypeCodes.BTMT_DEFCALL);
        t.func = new TInfo.FuncData();
        t.func.cc = cc;
        t.func.cm = cc << 4;
        t.func.returnType = encode(fd.getReturnType(), depth + 1);
        t.func.varArgs = fd.hasVarArgs();

        ParameterDefinition[] params = fd.getArguments();
        for (ParameterDefinition p : params) {
            TInfo.FuncArg arg = new TInfo.FuncArg();
            arg.type = encode(p.getDataType(), depth + 1);
            arg.name = p.getName();
            t.func.args.add(arg);
        }
        if (params.length == 0 && !fd.hasVarArgs()) {
            // Distinguish "takes nothing" from "arguments unknown".
            t.func.cc = TypeCodes.CM_CC_VOIDARG;
            t.func.cm = TypeCodes.CM_CC_VOIDARG << 4;
        }
        return t;
    }

    private static TInfo encodeFloat(DataType dt) {
        if (dt instanceof FloatDataType) {
            return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_FLOAT);
        }
        if (dt instanceof DoubleDataType) {
            return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_DOUBLE);
        }
        if (dt instanceof LongDoubleDataType) {
            return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_LNGDBL);
        }
        // Fall back on width, since Ghidra has more float types than IDA's four flags.
        switch (dt.getLength()) {
            case 4:  return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_FLOAT);
            case 8:  return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_DOUBLE);
            case 10:
            case 12:
            case 16: return simple(TypeCodes.BT_FLOAT, TypeCodes.BTMT_LNGDBL);
            default:
                throw new TInfoWriter.UnsupportedTypeException(
                    "no IDA float of width " + dt.getLength());
        }
    }

    private static TInfo encodeInteger(AbstractIntegerDataType dt) {
        int flags = dt.isSigned() ? TypeCodes.BTMT_SIGNED : TypeCodes.BTMT_USIGNED;
        // IDA separates the natural "int" from explicitly sized integers, and so does
        // Ghidra: IntegerDataType is `int`, whereas DWordDataType is "four bytes". Mapping
        // both onto BT_INT32 would widen every `int` in a pushed prototype into something
        // an IDA user reads as __int32.
        if (dt instanceof IntegerDataType || dt instanceof UnsignedIntegerDataType) {
            return simple(TypeCodes.BT_INT, flags);
        }
        return simple(widthToBaseType(dt.getLength()), flags);
    }

    /**
     * Undefined bytes become unsigned integers of the same width.
     *
     * IDA's own {@code BT_UNK} encodes its size through flags that only distinguish 0, 1-2,
     * 4-8 and 16 bytes, so it cannot express "exactly 4 unknown bytes". An unsigned integer
     * preserves the width, which is the part a consumer can actually act on.
     */
    private static TInfo encodeUndefined(DataType dt) {
        int len = dt.getLength();
        if (len <= 0) {
            return simple(TypeCodes.BT_UNK, 0);
        }
        return simple(widthToBaseType(len), TypeCodes.BTMT_USIGNED);
    }

    private static int widthToBaseType(int bytes) {
        switch (bytes) {
            case 1:  return TypeCodes.BT_INT8;
            case 2:  return TypeCodes.BT_INT16;
            case 4:  return TypeCodes.BT_INT32;
            case 8:  return TypeCodes.BT_INT64;
            case 16: return TypeCodes.BT_INT128;
            default:
                throw new TInfoWriter.UnsupportedTypeException(
                    "no IDA integer of width " + bytes);
        }
    }

    /**
     * The IDA {@code CM_CC_*} value for a Ghidra convention name.
     *
     * Unknown, absent and non-representable names become {@code CM_CC_UNKNOWN} rather than
     * an error: the prototype is still worth sharing even when the convention is not, and
     * IDA treats an unknown convention as "use the default for this compiler".
     */
    public static int fromGhidraConvention(String name) {
        if (name == null) {
            return TypeCodes.CM_CC_UNKNOWN;
        }
        switch (name) {
            case ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_cdecl:
                return TypeCodes.CM_CC_CDECL;
            case ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_stdcall:
                return TypeCodes.CM_CC_STDCALL;
            case ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_pascal:
                return TypeCodes.CM_CC_PASCAL;
            case ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_fastcall:
                return TypeCodes.CM_CC_FASTCALL;
            case ghidra.program.model.lang.CompilerSpec.CALLING_CONVENTION_thiscall:
                return TypeCodes.CM_CC_THISCALL;
            default:
                return TypeCodes.CM_CC_UNKNOWN;
        }
    }
}
