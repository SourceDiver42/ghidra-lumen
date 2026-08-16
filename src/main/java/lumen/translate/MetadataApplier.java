package lumen.translate;

import ghidra.app.services.DataTypeManagerService;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableUtilities;
import ghidra.program.model.symbol.SourceType;

import lumen.ida.FuncMetadata;
import lumen.ida.TInfo;
import lumen.ida.TypeCodes;

import java.util.ArrayList;
import java.util.List;

/**
 * Applies decoded IDA metadata to a Ghidra {@link Function}.
 *
 * The caller owns the transaction — one transaction per pull rather than one per function,
 * so an interrupted pull undoes cleanly as a unit.
 *
 * Everything is written with {@link SourceType#IMPORTED}, which outranks {@code ANALYSIS}
 * so the auto-analyzer will not overwrite it, while still sitting below
 * {@code USER_DEFINED} so the user's own work keeps priority.
 */
public final class MetadataApplier {

    private final Program program;
    private final Listing listing;
    private final DataTypeManager dtm;
    private final TypeTranslator types;
    private final ApplyOptions options;

    public MetadataApplier(Program program, DataTypeManagerService service, ApplyOptions options) {
        this.program = program;
        this.listing = program.getListing();
        this.dtm = program.getDataTypeManager();
        this.types = new TypeTranslator(program, service);
        this.options = options != null ? options : ApplyOptions.defaults();
    }

    /**
     * Applies one function's metadata.
     *
     * @param name the pulled function name, or null to leave the name alone
     */
    public void apply(Function function, String name, FuncMetadata md, ApplyResult result) {
        if (function == null || md == null) {
            return;
        }

        if (options.applyName && name != null && !name.isEmpty()) {
            applyName(function, name, result);
        }
        if (options.applyPrototype && md.prototype != null) {
            applyPrototype(function, md, result);
        }
        if (options.applyComments) {
            applyComments(function, md, result);
        }
        if (options.applyStackFrame && md.frame != null) {
            applyStackFrame(function, md.frame, result);
        }

        result.warnAll(types.getWarnings());
        types.clearWarnings();
        for (String w : md.warnings) {
            result.warn(function.getName() + ": " + w);
        }
    }

    // -------------------------------------------------------------------------
    // Name
    // -------------------------------------------------------------------------

    private void applyName(Function function, String name, ApplyResult result) {
        SourceType current = function.getSymbol().getSource();
        if (current == SourceType.USER_DEFINED && !options.overwriteUserDefined) {
            result.skippedProtected++;
            return;
        }
        if (name.equals(function.getName())) {
            return;
        }
        try {
            function.setName(name, SourceType.IMPORTED);
            result.namesApplied++;
        } catch (Exception e) {
            // A duplicate or syntactically invalid name is expected often enough that it is
            // not worth failing the whole pull over.
            result.warn("Could not rename " + function.getEntryPoint() + " to \"" + name
                + "\": " + e.getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Prototype
    // -------------------------------------------------------------------------

    private void applyPrototype(Function function, FuncMetadata md, ApplyResult result) {
        if (md.typeIsAuto && !options.applyAutoTypes) {
            return;
        }
        if (function.getSignatureSource() == SourceType.USER_DEFINED
                && !options.overwriteUserDefined) {
            result.skippedProtected++;
            return;
        }

        TInfo proto = md.prototype;
        if (proto.func == null) {
            result.warn(function.getName() + ": type info is not a function type");
            return;
        }
        TInfo.FuncData fn = proto.func;

        if (fn.argsUnknown) {
            // IDA is telling us it does not know the parameters. Applying an empty list
            // would assert "takes no arguments", which is a different and wrong claim.
            result.warn(function.getName() + ": prototype has an unknown argument list; "
                + "applying return type only");
        }

        try {
            DataType returnType = resolve(types.translate(fn.returnType));
            ReturnParameterImpl returnVar = new ReturnParameterImpl(returnType, program);

            List<Parameter> params = new ArrayList<>();
            if (!fn.argsUnknown) {
                int index = 0;
                for (TInfo.FuncArg arg : fn.args) {
                    index++;
                    if (arg.isRetPtr()) {
                        // Ghidra synthesises the hidden return-storage pointer itself.
                        continue;
                    }
                    DataType dt = resolve(types.translate(arg.type));
                    String argName = (arg.name != null && !arg.name.isEmpty())
                        ? arg.name : ("param_" + index);
                    params.add(new ParameterImpl(argName, dt, program));
                }
            }

            String cc = CallingConventions.toGhidra(fn.cc, program);
            if (CallingConventions.isUserCall(fn.cc)) {
                // IDA's __usercall pins each argument to a specific register, but those
                // register numbers are processor-module indices with no published mapping
                // to Ghidra register names. Guessing would produce a signature that looks
                // authoritative and decompiles wrongly, so apply the types with Ghidra's
                // own storage assignment and say plainly that the locations were dropped.
                result.warn(function.getName() + ": IDA " + TypeCodes.ccName(fn.cc)
                    + " argument locations cannot be mapped to Ghidra registers; "
                    + "applied types with default storage");
                cc = null;
            }

            if (fn.argsUnknown) {
                function.setReturnType(returnType, SourceType.IMPORTED);
            } else {
                function.updateFunction(cc, returnVar, params,
                    FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
                    options.overwriteUserDefined, SourceType.IMPORTED);
            }

            function.setVarArgs(fn.varArgs);
            if (fn.spoiled != null && fn.spoiled.isNoReturn()) {
                function.setNoReturn(true);
            }
            result.prototypesApplied++;
        } catch (Exception e) {
            result.warn(function.getName() + ": could not apply prototype: " + e.getMessage());
        }
    }

    private DataType resolve(DataType dt) {
        if (dt == null) {
            return DataType.DEFAULT;
        }
        // REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD fills in Ghidra's own empty
        // forward-declared structs instead of spawning a parallel "Foo.conflict".
        return dtm.resolve(dt,
            DataTypeConflictHandler.REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER);
    }

    // -------------------------------------------------------------------------
    // Comments
    // -------------------------------------------------------------------------

    private void applyComments(Function function, FuncMetadata md, ApplyResult result) {
        Address entry = function.getEntryPoint();

        if (md.funcComment != null && !md.funcComment.isEmpty()) {
            if (setComment(entry, CommentType.PLATE, md.funcComment)) {
                result.commentsApplied++;
            }
        }
        if (md.funcRepeatableComment != null && !md.funcRepeatableComment.isEmpty()) {
            if (setComment(entry, CommentType.REPEATABLE, md.funcRepeatableComment)) {
                result.commentsApplied++;
            }
        }

        for (FuncMetadata.InsnComment c : md.insnComments) {
            Address addr = offsetAddress(function, c.offset);
            if (addr != null && setComment(addr, CommentType.EOL, c.text)) {
                result.commentsApplied++;
            }
        }
        for (FuncMetadata.InsnComment c : md.insnRepeatableComments) {
            Address addr = offsetAddress(function, c.offset);
            if (addr == null) {
                continue;
            }
            // A repeatable comment at the entry point is the same slot the function's own
            // repeatable comment occupies, so applying it here would overwrite what we just
            // set. IDA has the same collision and resolves it the same way round.
            if (addr.equals(entry) && md.funcRepeatableComment != null
                    && !md.funcRepeatableComment.isEmpty()) {
                continue;
            }
            if (setComment(addr, CommentType.REPEATABLE, c.text)) {
                result.commentsApplied++;
            }
        }
        for (FuncMetadata.ExtraComment c : md.extraComments) {
            Address addr = offsetAddress(function, c.offset);
            if (addr == null) {
                continue;
            }
            if (c.anterior != null && !c.anterior.isEmpty()
                    && setComment(addr, CommentType.PRE, c.anterior)) {
                result.commentsApplied++;
            }
            if (c.posterior != null && !c.posterior.isEmpty()
                    && setComment(addr, CommentType.POST, c.posterior)) {
                result.commentsApplied++;
            }
        }
    }

    /** @return false when an existing comment was left in place */
    private boolean setComment(Address addr, CommentType type, String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        String existing = listing.getComment(type, addr);
        if (existing != null && !existing.isEmpty()) {
            // Comments carry no SourceType, so "already has one" is the only signal we have
            // that a human may have written it.
            if (!options.overwriteUserDefined || existing.equals(text)) {
                return false;
            }
        }
        listing.setComment(addr, type, text);
        return true;
    }

    /**
     * Resolves a metadata offset to an address inside the function.
     *
     * The range check is load-bearing rather than defensive: IDA locates annotations by
     * {@code (chunk, offset)} and the serialized form collapses that to one number, so for
     * a function with tail chunks the offset may not be measured from the entry point at
     * all. Rejecting anything outside the body keeps a mis-decode from scattering comments
     * across unrelated code.
     */
    private Address offsetAddress(Function function, long offset) {
        if (offset < 0) {
            return null;
        }
        try {
            Address addr = function.getEntryPoint().add(offset);
            return function.getBody().contains(addr) ? addr : null;
        } catch (Exception e) {
            return null;
        }
    }

    // -------------------------------------------------------------------------
    // Stack frame
    // -------------------------------------------------------------------------

    /**
     * Applies IDA's stack variables.
     *
     * <p>IDA measures a frame variable from the bottom of the frame, with the layout
     * {@code [locals: frsize][saved regs: frregs][return address][args]}. Ghidra measures
     * from the return address. So the conversion is
     * {@code ghidraOffset = idaOffset - frsize - frregs}, plus Ghidra's own return-address
     * offset for architectures that do not put it at zero.
     *
     * This only holds for a downward-growing stack with the return address on it; on
     * architectures using a link register the whole frame model differs, so we skip rather
     * than place variables at plausible-looking wrong offsets.
     */
    private void applyStackFrame(Function function, FuncMetadata.FrameDesc frame,
                                 ApplyResult result) {
        StackFrame stack = function.getStackFrame();
        if (stack == null || !stack.growsNegative()) {
            result.warn(function.getName() + ": stack frame layout is not downward-growing; "
                + "IDA frame variables skipped");
            return;
        }

        long base = frame.localSize + frame.savedRegsSize;
        int returnAddressOffset = stack.getReturnAddressOffset();

        for (FuncMetadata.FrameVar var : frame.vars) {
            if (!var.hasOffset) {
                continue;
            }
            long ghidraOffset = var.offset - base + returnAddressOffset;
            if (ghidraOffset < Integer.MIN_VALUE || ghidraOffset > Integer.MAX_VALUE) {
                continue;
            }

            int size = var.hasSize && var.sizeBytes > 0 && var.sizeBytes <= 0x10000
                ? (int) var.sizeBytes : 0;
            DataType dt = (var.type != null)
                ? resolve(types.translate(var.type, size))
                : Undefined.getUndefinedDataType(Math.max(1, Math.min(8, size == 0 ? 1 : size)));

            String name = (var.name != null && !var.name.isEmpty())
                ? var.name : null;  // null lets Ghidra assign its default local_XX name

            // Anything already at this offset that the user put there wins, unless the
            // caller asked otherwise.
            Variable existing = stack.getVariableContaining((int) ghidraOffset);
            if (existing != null && existing.getSource() == SourceType.USER_DEFINED
                    && !options.overwriteUserDefined) {
                result.skippedProtected++;
                continue;
            }

            try {
                Variable v = new LocalVariableImpl(name, dt, (int) ghidraOffset, program);
                // Clear anything overlapping; we have already decided it is ours to replace.
                VariableUtilities.checkVariableConflict(function, v, v.getVariableStorage(), true);
                function.addLocalVariable(v, SourceType.IMPORTED);
                result.stackVarsApplied++;
            } catch (Exception e) {
                result.warn(function.getName() + ": stack variable "
                    + (name != null ? name : "@" + ghidraOffset) + ": " + e.getMessage());
            }
        }
    }
}
