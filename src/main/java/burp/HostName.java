package burp;

import java.net.IDN;
import java.text.ParseException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;

/**
 * The host rule: the name a host's Domain Mapping is kept under ({@link #name}), apart from where {@link MappingStore}
 * keeps it. A host in another script is named by its xn-- form, which Java makes by IDNA 2003 where browsers use
 * UTS #46, so a host the two would convert differently, or that IDNA 2003 cannot convert though browsers can, is
 * refused with a request for its xn-- form.
 */
final class HostName {
    private HostName() {}

    /**
     * The name a host's mapping is kept under: the host in lower case. A host in another script, such as bücher.example,
     * is first written in its xn-- form (IDNA ToASCII), xn--bcher-kva.example, the form a request carries it in. An
     * ASCII host is only lower-cased.
     *
     * Java converts by IDNA 2003, while browsers convert by UTS #46, which keeps four characters IDNA 2003 changes or
     * drops: ß, ς, the zero-width non-joiner and the zero-width joiner. IDNA 2003 turns faß.de into fass.de, another
     * host, where a browser sends xn--fa-hia.de, so a host holding any of them is refused before it is converted, and
     * the refusal asks for the host's xn-- form, which is ASCII and so is only lower-cased. IDNA 2003 knows only the
     * characters of Unicode 3.2 too, so it refuses a host holding a letter assigned since, such as U+0D7A, that browsers
     * convert; that refusal names the character and asks for the xn-- form the same way. A host that also holds a code
     * point the Unicode version Java knows (15.0 on Java 21) has not assigned, such as U+0378, gets neither refusal and
     * is refused with IDNA's own reason: browsers refuse a host holding a code point no Unicode version has assigned,
     * so it has no xn-- form to ask for. A letter assigned in a later Unicode version than Java's, such as U+2EBF0 from
     * Unicode 15.1, counts as unassigned too.
     *
     * @throws IllegalArgumentException when the host holds one of those four characters or a letter IDNA 2003 does not
     *     know, naming it and asking for the host's xn-- form, or when IDNA cannot convert the host for another reason,
     *     such as a code point Java's Unicode has not assigned, giving IDNA's reason with any label it names set apart
     */
    static String name(String host) {
        return (isAscii(host) ? host : toAscii(host)).toLowerCase(Locale.ROOT);
    }

    static boolean isAscii(String host) {
        return host.chars().allMatch(c -> c < 0x80);
    }

    /**
     * The characters browsers keep in a host's xn-- form (UTS #46 non-transitional processing, as the WHATWG URL Standard
     * asks) but IDNA 2003 maps to others or drops: the UTS #46 deviation characters.
     */
    private static final Set<Integer> DEVIATIONS = Set.of(0x00DF, 0x03C2, 0x200C, 0x200D);

    /** Words for the characters a refusal cannot show, as nothing of them can be seen. */
    private static final Map<Integer, String> INVISIBLE = Map.of(
            0x200C, "a zero-width non-joiner",
            0x200D, "a zero-width joiner");

    /** The way round a host the extension cannot name as browsers do, which a refusal ends with. */
    private static final String XN_FORM_HINT = "Add the host's xn-- form instead, as Proxy history shows it.";

    private static String toAscii(String host) {
        // A host holding a code point Java's Unicode has not assigned gets no request for its xn-- form; name says why.
        boolean allAssigned = host.codePoints().allMatch(Character::isDefined);
        if (allAssigned) {
            refuseIfHolding(host, DEVIATIONS::contains, ". Browsers keep it in the xn-- form they send the host in, but "
                    + "the extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not "
                    + "match the host's requests.", null);
        }
        try {
            return IDN.toASCII(host);
        } catch (IllegalArgumentException e) {
            if (allAssigned) {
                refuseIfHolding(host, HostName::unknownToIdna2003, ", which the extension cannot convert to the xn-- "
                        + "form requests carry the host in: it converts a host by IDNA 2003, which knows only the "
                        + "characters of Unicode 3.2.", e);
            }
            // IDN wraps the ParseException that says why; its own message would start with that exception's class.
            String reason = e.getCause() instanceof ParseException cause ? cause.getMessage() : e.getMessage();
            throw new IllegalArgumentException("The host " + host + " cannot be converted to its xn-- form, the form "
                    + "requests carry it in: " + labelSetApart(reason) + ".", e);
        }
    }

    /**
     * The reasons IDNA follows straight with the label they name, as IDNA writes them: one for a label that breaks the
     * BiDi rules, such as one mixing right-to-left and left-to-right letters, "...BiDi code points.\u05D0a", and one for a
     * label holding a code point IDNA prohibits, such as the private-use U+E000, "...found in the inputa\uE000".
     */
    private static final List<String> REASONS_GLUED_TO_THEIR_LABEL = List.of(
            "The input does not conform to the rules for BiDi code points.",
            "A prohibited code point was found in the input");

    /**
     * IDNA's reason with the label it names set apart, as a refusal gives it: a reason among
     * {@link #REASONS_GLUED_TO_THEIR_LABEL} loses any full stop it ends with and is parted from its label by ": ",
     * "...BiDi code points: \u05D0a" and "...found in the input: a\uE000". Any other reason is given as IDNA wrote it.
     */
    private static String labelSetApart(String reason) {
        for (String glued : REASONS_GLUED_TO_THEIR_LABEL) {
            if (reason.startsWith(glued) && reason.length() > glued.length()) {
                String sentence = glued.endsWith(".") ? glued.substring(0, glued.length() - 1) : glued;
                return sentence + ": " + reason.substring(glued.length());
            }
        }
        return reason;
    }

    /**
     * Refuses host when it holds a character among those: the refusal names the first such character, says why it is
     * refused (because follows the character's name), and ends with {@link #XN_FORM_HINT}. cause, when not null, is the
     * exception behind the refusal. Returns when host holds none.
     */
    private static void refuseIfHolding(String host, IntPredicate among, String because, Throwable cause) {
        host.codePoints().filter(among).findFirst().ifPresent(c -> {
            throw new IllegalArgumentException("The host " + host + " holds " + describe(c) + because + " " + XN_FORM_HINT,
                    cause);
        });
    }

    /** The character c as a refusal names it: itself, or words for one that cannot be seen, then its code point. */
    private static String describe(int c) {
        return INVISIBLE.getOrDefault(c, Character.toString(c)) + String.format(" (U+%04X)", c);
    }

    /**
     * Whether c is a code point Unicode 3.2 had not assigned, which is all IDNA 2003 knows: IDNA refuses it on its own,
     * and takes it when told to allow unassigned characters. {@link #toAscii} asks only about a host whose code points
     * are all assigned, so there c is a character Unicode has assigned since.
     */
    private static boolean unknownToIdna2003(int c) {
        String character = Character.toString(c);
        return c >= 0x80 && !converts(character, 0) && converts(character, IDN.ALLOW_UNASSIGNED);
    }

    private static boolean converts(String text, int flags) {
        try {
            IDN.toASCII(text, flags);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * The name host's mapping is kept under: its {@link #name}, or for a host name refuses, the host in lower case,
     * the name {@link MappingStore#load} keeps a mapping saved under such a host by. Never throws.
     */
    static String keptName(String host) {
        try {
            return name(host);
        } catch (IllegalArgumentException e) {
            return host.toLowerCase(Locale.ROOT);
        }
    }
}
