package lumen.translate;

import ghidra.program.model.data.GenericCallingConvention;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.Program;

import lumen.ida.TypeCodes;

/**
 * Maps IDA calling conventions onto Ghidra's.
 *
 * <p>Ghidra is fussier than IDA here, in a way that is easy to get wrong:
 * <ul>
 * <li>{@code Function.setCallingConvention} accepts {@code "unknown"}, {@code "default"},
 *     any name the program's {@link CompilerSpec} defines, and — as a special case — the
 *     handful of names {@link GenericCallingConvention} knows, even when the compiler spec
 *     does not define them. The name then sticks in the database but has no
 *     {@code PrototypeModel} behind it, so storage falls back to the default model.</li>
 * <li>Any other unrecognised name throws {@code InvalidInputException}.</li>
 * </ul>
 * So we resolve against the compiler spec first and only fall back to a generic name when
 * one exists, returning null — meaning "leave the convention alone" — otherwise.
 */
public final class CallingConventions {

    private CallingConventions() {}

    /**
     * The Ghidra convention name for an IDA {@code CM_CC_*} value, or null when there is
     * no faithful mapping and the caller should leave the function's convention unchanged.
     *
     * {@code CM_CC_ELLIPSIS} maps to {@code __cdecl}: Ghidra models varargs as a flag on
     * the function rather than as a distinct convention, so the caller must also call
     * {@code setVarArgs(true)}.
     *
     * {@code CM_CC_PASCAL} maps to {@code __pascal} where the compiler spec defines it.
     * Note that IDA's pascal also reverses argument order, which Ghidra's does not model —
     * argument order is preserved as serialized.
     *
     * The {@code CM_CC_SPECIAL} family ({@code __usercall} / {@code __userpurge}) has no
     * name-based equivalent; those are applied through custom variable storage instead.
     */
    public static String toGhidra(int idaCc, Program program) {
        String name = genericName(idaCc);
        if (name == null) {
            return null;
        }
        CompilerSpec spec = program.getCompilerSpec();
        if (spec != null && spec.getCallingConvention(name) != null) {
            return name;
        }
        // Not defined by this compiler spec. Ghidra still accepts the GenericCallingConvention
        // names, so the label survives even though storage will use the default model.
        if (GenericCallingConvention.getGenericCallingConvention(name)
                != GenericCallingConvention.unknown) {
            return name;
        }
        return null;
    }

    /** The bare convention name for an IDA cc, ignoring what the program supports. */
    public static String genericName(int idaCc) {
        switch (idaCc) {
            case TypeCodes.CM_CC_CDECL:
            case TypeCodes.CM_CC_ELLIPSIS:
                return CompilerSpec.CALLING_CONVENTION_cdecl;
            case TypeCodes.CM_CC_STDCALL:
                return CompilerSpec.CALLING_CONVENTION_stdcall;
            case TypeCodes.CM_CC_PASCAL:
                return CompilerSpec.CALLING_CONVENTION_pascal;
            case TypeCodes.CM_CC_FASTCALL:
                return CompilerSpec.CALLING_CONVENTION_fastcall;
            case TypeCodes.CM_CC_THISCALL:
                return CompilerSpec.CALLING_CONVENTION_thiscall;
            default:
                // CM_CC_UNKNOWN, CM_CC_VOIDARG, CM_CC_INVALID, CM_CC_MANUAL, the reserved
                // values, and the CM_CC_SPECIAL family all fall through here.
                return null;
        }
    }

    /** True when the convention specifies argument locations explicitly (IDA usercall). */
    public static boolean isUserCall(int idaCc) {
        return TypeCodes.isSpecialCc(idaCc);
    }
}
