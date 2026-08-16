package lumen.translate;

/**
 * What a pull is allowed to change on a function.
 *
 * The defaults are deliberately conservative: Lumina data is other people's guesses about
 * your binary, and a pull that silently replaces your own analysis is worse than one that
 * skips a few functions. IDA 7.5 went the other way — it hardcodes a no-override flag in
 * {@code apply_metadata}, so pulled type and frame data is dropped whenever any local data
 * exists, auto-generated or not. Neither extreme is right, hence the flag.
 */
public final class ApplyOptions {

    /** Apply the pulled function name. */
    public boolean applyName = true;
    /** Apply the pulled prototype: return type, parameters, calling convention. */
    public boolean applyPrototype = true;
    /** Apply function and instruction comments. */
    public boolean applyComments = true;
    /** Apply stack frame variables. */
    public boolean applyStackFrame = true;

    /**
     * Overwrite markup whose current source is {@code USER_DEFINED}.
     *
     * When false (the default) anything you named or typed yourself is left alone, and only
     * {@code DEFAULT}, {@code ANALYSIS}, {@code AI} and {@code IMPORTED} markup is replaced.
     */
    public boolean overwriteUserDefined = false;

    /**
     * Apply prototypes IDA marked as auto-generated ({@code is_auto}).
     *
     * These are IDA's own guesses rather than anything a person asserted, so they are worth
     * rather less than a hand-written prototype and are skipped by default.
     */
    public boolean applyAutoTypes = false;

    public static ApplyOptions defaults() {
        return new ApplyOptions();
    }
}
