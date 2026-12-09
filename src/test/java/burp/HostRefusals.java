package burp;

/**
 * The refusals of a host the extension cannot name as browsers do, as the operator reads them in Add Domain, Add Gateway
 * and the warning on a kept mapping: written out once here, so each test that pins one says only the host and what the
 * refusal names: the character it refuses the host for, as the refusal names it, or the label IDNA's reason names, or,
 * for a reason with no refusal of its own here, IDNA's reason.
 */
final class HostRefusals {
    private HostRefusals() {}

    /** The refusal of host for holding ß, ς or a zero-width joiner or non-joiner, named as named, such as "ß (U+00DF)". */
    static String keptByBrowsersChangedByIdna2003(String host, String named) {
        return "The host " + host + " holds " + named + ". Browsers keep it in the xn-- form they send the host in, but the "
                + "extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not match the "
                + "host's requests. Add the host's xn-- form instead, as Proxy history shows it.";
    }

    /** The refusal of host for holding a character newer than Unicode 3.2, named as named, such as "😀 (U+1F600)". */
    static String newerThanUnicode32(String host, String named) {
        return "The host " + host + " holds " + named + ", which the extension cannot convert to the xn-- form requests "
                + "carry the host in: it converts a host by IDNA 2003, which knows only the characters of Unicode 3.2. "
                + "Add the host's xn-- form instead, as Proxy history shows it.";
    }

    /**
     * The refusal of host that IDNA cannot convert, giving IDNA's own reason, such as "The label in the input is too
     * long", and no request for an xn-- form.
     */
    static String idnaCannotConvert(String host, String reason) {
        return "The host " + host + " cannot be converted to its xn-- form, the form requests carry it in: " + reason + ".";
    }

    /**
     * The refusal of host whose label holds a code point Java's Unicode has not assigned, such as U+0378, giving IDNA's
     * reason and, after a space, the label it names, with no request for an xn-- form.
     */
    static String unassignedCodePoint(String host, String label) {
        return idnaCannotConvert(host, "An unassigned code point was found in the input " + label);
    }

    /**
     * The refusal of host whose label mixes right-to-left and left-to-right letters, giving IDNA's reason and, after a
     * colon, the label it names, such as "\u05D0a".
     */
    static String mixedDirections(String host, String label) {
        return idnaCannotConvert(host, "The input does not conform to the rules for BiDi code points: " + label);
    }

    /**
     * The refusal of host whose label holds a code point IDNA prohibits, such as the private-use U+E000 or the
     * left-to-right mark U+200E, giving IDNA's reason and, after a colon, the label it names, such as "a\uE000".
     */
    static String prohibitedCodePoint(String host, String label) {
        return idnaCannotConvert(host, "A prohibited code point was found in the input: " + label);
    }
}
