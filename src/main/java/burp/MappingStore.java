package burp;

import burp.api.montoya.persistence.PersistedObject;
import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntPredicate;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * The Domain Mappings: one per host, whatever case the host is written in, and for a host in another script whether it
 * is written in that script or in its xn-- form. A mapping is named by {@link #name}: its host in lower case, in its
 * xn-- form. The one exception is a mapping a project saved under a host {@link #name} refuses, from before Add Domain
 * refused such a host: it is kept under that host in lower case (see {@link #load}). Every path that adds, edits,
 * removes or looks up a mapping goes through here. Mass gateway setup ({@link MassSetupHosts}) groups the hosts of its
 * requests by their lower case itself, so that it skips a host in another script under the name Burp gave it, as the
 * target parser refuses that host, rather than renaming it or failing on it here; each host it makes gateways for is
 * ASCII, which this store names by its lower case too, and it adds their mappings through here.
 *
 * Edited on Swing's event thread while Burp's request threads look mappings up, so the store is concurrent.
 */
final class MappingStore {
    /** What {@link DomainConfig#addGateway} asks for. Only the store makes one, after its refusals. */
    static final class Admission {
        private Admission() {}
    }

    private static final Admission ADMITTED = new Admission();
    private final ConcurrentSkipListMap<String, DomainConfig> mappings = new ConcurrentSkipListMap<>();
    private final Function<String, DomainConfig> newMapping;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    MappingStore() {
        this(DomainConfig::new);
    }

    /** newMapping makes the mapping for a name the store holds none for; tests use it to stand in a mapping. */
    MappingStore(Function<String, DomainConfig> newMapping) {
        this.newMapping = newMapping;
    }

    /**
     * listener runs after each change to the mappings' gateways, on the thread that made it: a gateway added, removed or
     * given a new weight, a mapping removed, the mappings cleared or loaded.
     */
    void onChange(Runnable listener) {
        listeners.add(listener);
    }

    private void changed() {
        listeners.forEach(Runnable::run);
    }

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
     * convert; that refusal names the character and asks for the xn-- form the same way.
     *
     * @throws IllegalArgumentException when the host holds one of those four characters, or IDNA cannot convert a host
     *     in another script, saying why
     */
    static String name(String host) {
        return (isAscii(host) ? host : toAscii(host)).toLowerCase(Locale.ROOT);
    }

    private static boolean isAscii(String host) {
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

    /** The way round a host the store cannot name as browsers do, which a refusal ends with. */
    private static final String XN_FORM_HINT = "Add the host's xn-- form instead, as Proxy history shows it.";

    private static String toAscii(String host) {
        refuseIfHolding(host, DEVIATIONS::contains, ". Browsers keep it in the xn-- form they send the host in, but the "
                + "extension converts a host by IDNA 2003, which changes or drops it, so its mapping would not match the "
                + "host's requests.", null);
        try {
            return IDN.toASCII(host);
        } catch (IllegalArgumentException e) {
            refuseIfHolding(host, MappingStore::unknownToIdna2003, ", which the extension cannot convert to the xn-- form "
                    + "requests carry the host in: it converts a host by IDNA 2003, which knows only the characters of "
                    + "Unicode 3.2.", e);
            // IDN wraps the ParseException that says why; its own message would start with that exception's class.
            String reason = e.getCause() instanceof ParseException cause ? cause.getMessage() : e.getMessage();
            throw new IllegalArgumentException("The host " + host + " cannot be converted to its xn-- form, the form "
                    + "requests carry it in: " + reason + ".", e);
        }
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
     * Whether c is a character Unicode 3.2 had not assigned, which is all IDNA 2003 knows, but Unicode has assigned
     * since: IDNA refuses it on its own, and takes it when told to allow unassigned characters. A code point still
     * unassigned is not one: browsers refuse a host holding it too, so there is no xn-- form to ask for.
     */
    private static boolean unknownToIdna2003(int c) {
        String character = Character.toString(c);
        return c >= 0x80 && Character.isDefined(c) && !converts(character, 0) && converts(character, IDN.ALLOW_UNASSIGNED);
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
     * the name {@link #load} keeps a mapping saved under such a host by. Never throws.
     */
    private static String keptName(String host) {
        try {
            return name(host);
        } catch (IllegalArgumentException e) {
            return host.toLowerCase(Locale.ROOT);
        }
    }

    /** The host's mapping, or null when there is none. */
    DomainConfig find(String host) {
        return host == null ? null : mappings.get(keptName(host));
    }

    /** The host's mapping, made (enabled, with no gateway) when there is none. */
    DomainConfig ensure(String host) {
        return mappings.computeIfAbsent(name(host), newMapping);
    }

    /**
     * What Add Domain did: the mapping it made and the line for the extension output, or both null when the host
     * already had a mapping.
     */
    record Addition(DomainConfig mapping, String message) {}

    /**
     * Add Domain: makes the mapping of host, as the operator entered it, enabled with no gateway. A host in another
     * script is kept under its xn-- form ({@link #name}), and the line names the form entered too. When the host already
     * has a mapping, whatever case or form it was entered in, nothing changes.
     *
     * @throws IllegalArgumentException when {@link #name} refuses the host, saying why; nothing changes
     */
    Addition add(String host) {
        String name = name(host);
        DomainConfig made = newMapping.apply(name);
        if (mappings.putIfAbsent(name, made) != null) return new Addition(null, null);
        boolean converted = !name.equals(host.toLowerCase(Locale.ROOT));
        return new Addition(made, "Added domain: " + name + (converted ? " (entered as " + host + ")" : ""));
    }

    /**
     * {@link #addGateway(String, GatewayConfig, Target)} for a gateway whose target the caller does not know: the Add
     * Gateway dialog, where the operator types the gateway URL, and a project being loaded, which saves no target.
     */
    boolean addGateway(String host, GatewayConfig gateway) {
        return addGateway(host, gateway, null);
    }

    /**
     * The one way a gateway enters a mapping, from every path: the Add Gateway dialog, Use Selected, mass setup, MCP
     * creation and a project being loaded. Makes the host's mapping when there is none. False when the mapping
     * already holds the gateway's URL.
     *
     * A gateway URL the rotator cannot send a rotated request to is refused: one that is not a URL, whose scheme is not
     * http or https, or that names no host. Such a gateway would fail every request that picked it.
     *
     * target is the backend the gateway proxies to, when the caller knows it (null when it does not). A gateway made
     * for a path of its host is refused: a mapping sends every path of its host through each of its gateways, and such
     * a gateway would put its path in front of every one.
     *
     * @throws IllegalArgumentException saying why the gateway is refused; the mappings are left as they were
     */
    boolean addGateway(String host, GatewayConfig gateway, Target target) {
        refuseUnusableUrl(gateway.getGatewayUrl());
        if (target != null && target.hasPath()) {
            String origin = target.withoutPath().url();
            throw new IllegalArgumentException(gateway.label() + " was made for " + target.pathAndWhy() + ". Update Gateway to "
                    + origin + " and add it again.");
        }
        return admit(ensure(host), gateway);
    }

    /** Puts a gateway the store did not refuse into mapping. False when the mapping already holds its URL. */
    private boolean admit(DomainConfig mapping, GatewayConfig gateway) {
        boolean added = mapping.addGateway(gateway, ADMITTED);
        if (added) changed();
        return added;
    }

    /** Throws IllegalArgumentException naming why the rotator could not send a request to gatewayUrl. */
    private static void refuseUnusableUrl(String gatewayUrl) {
        URI url;
        try {
            url = new URI(gatewayUrl);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("The gateway URL " + gatewayUrl + " is not a URL: " + e.getReason()
                    + (e.getIndex() >= 0 ? " at index " + e.getIndex() : "") + ".");
        }
        String scheme = url.getScheme();
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("The gateway URL " + gatewayUrl + (scheme == null ? " has no scheme" : " has the scheme " + scheme)
                    + ". The rotator sends rotated requests over http or https only, so a gateway URL must start with http:// or https://.");
        }
        if (url.getHost() == null) {
            throw new IllegalArgumentException("The gateway URL " + gatewayUrl + " names no host for the rotator to send rotated requests to.");
        }
    }

    /**
     * Gives the host's gateway with this URL a new weight, where it is in the mapping. A gateway already in a mapping is
     * never checked again here, so a weight edit never takes one out. False when the host's mapping holds no such
     * gateway, or there is none.
     */
    boolean setWeight(String host, String gatewayUrl, int weight) {
        DomainConfig mapping = find(host);
        boolean set = mapping != null && mapping.setWeight(gatewayUrl, weight);
        if (set) changed();
        return set;
    }

    /** Takes the gateway with this URL out of the host's mapping. False when the mapping holds no such gateway, or there is none. */
    boolean removeGateway(String host, String gatewayUrl) {
        DomainConfig mapping = find(host);
        boolean removed = mapping != null && mapping.removeGateway(gatewayUrl);
        if (removed) changed();
        return removed;
    }

    /** A mapping {@link #removeGatewaysOf} took gateways out of, and how many it took. */
    record Removal(DomainConfig mapping, int removed) {}

    /**
     * Takes every gateway of the REST API ({@link GatewayConfig#belongsTo}) out of each mapping whose name from accepts.
     * Returns the mappings that lost any, in name order, with how many each lost.
     */
    List<Removal> removeGatewaysOf(GatewayCleanup.Resource api, Predicate<String> from) {
        List<Removal> removals = new ArrayList<>();
        for (Map.Entry<String, DomainConfig> entry : mappings.entrySet()) {
            if (!from.test(entry.getKey())) continue;
            int removed = entry.getValue().removeGatewaysOf(api);
            if (removed == 0) continue;
            removals.add(new Removal(entry.getValue(), removed));
            changed();
        }
        return removals;
    }

    /** Removes the host's mapping and returns it, or null when there was none. */
    DomainConfig remove(String host) {
        DomainConfig removed = mappings.remove(keptName(host));
        if (removed != null) changed();
        return removed;
    }

    void clear() {
        mappings.clear();
        changed();
    }

    /** Every mapping, ordered by name. */
    Collection<DomainConfig> all() {
        return Collections.unmodifiableCollection(mappings.values());
    }

    /**
     * Replaces the mappings with those the project holds. Mappings saved under hosts that differ only in case, or that
     * name one host in its own script and in its xn-- form, as earlier versions could save them, load as one mapping
     * under the host's {@link #name}: it holds the gateways of each, once, it is enabled if any of them was, and it
     * keeps the rotation strategy of the one saved first. Each such merge is logged, and so is a lone mapping saved
     * under a host in another script, which loads under its xn-- form. A saved gateway the store refuses (see
     * {@link #addGateway(String, GatewayConfig, Target)}) is skipped and logged, and the rest of its mapping loads.
     *
     * A mapping saved under a host {@link #name} refuses, as Add Domain took one before it refused such a host (one IDNA
     * cannot convert, or one holding a character IDNA 2003 changes or drops where browsers keep it, such as faß.de), is
     * kept under the host in lower case, with its gateways, so nothing saved is lost, and the next save writes it back.
     * No request can match it, since requests carry a host in the xn-- form browsers make, so the log warns of it and
     * says how to remove it.
     */
    void load(PersistedObject project, Consumer<String> log) {
        clear();
        Map<String, List<String>> savedAs = new LinkedHashMap<>();
        Map<String, String> unmatchable = new LinkedHashMap<>();
        for (PersistedObject saved : children(project, "domain_")) {
            String host = saved.getString("domain");
            if (host == null) continue;
            String name;
            try {
                name = name(host);
            } catch (IllegalArgumentException e) {
                name = keptName(host);
                unmatchable.putIfAbsent(name, e.getMessage());
            }
            List<String> spellings = savedAs.computeIfAbsent(name, n -> new ArrayList<>());
            boolean first = spellings.isEmpty();
            spellings.add(host);
            DomainConfig mapping = mappings.computeIfAbsent(name, newMapping);
            boolean enabled = savedEnabled(saved);
            mapping.setEnabled(first ? enabled : mapping.isEnabled() || enabled);
            String strategy = saved.getString("strategy");
            if (first && strategy != null) {
                try {
                    mapping.setStrategy(DomainConfig.RotationStrategy.valueOf(strategy));
                } catch (IllegalArgumentException e) {
                    // An unknown strategy leaves the default.
                }
            }
            for (PersistedObject gateway : children(saved, "gateway_")) {
                String url = gateway.getString("url");
                String region = gateway.getString("region");
                Integer weight = gateway.getInteger("weight");
                if (url == null || region == null) continue;
                try {
                    GatewayConfig loaded = new GatewayConfig(url, region, weight != null ? weight : 100);
                    refuseUnusableUrl(loaded.getGatewayUrl());
                    admit(mapping, loaded);
                } catch (IllegalArgumentException e) {
                    log.accept("Skipped a gateway of the domain mapping " + mapping.getDomain() + ": " + e.getMessage());
                }
            }
        }
        savedAs.forEach((name, spellings) -> {
            String why = unmatchable.get(name);
            boolean converted = why == null && !spellings.stream().allMatch(MappingStore::isAscii);
            if (spellings.size() > 1) {
                log.accept("Merged the domain mappings " + String.join(", ", spellings) + " into " + name
                        + (converted ? ": a host has one mapping, under the xn-- form requests carry it in"
                                : ": a host has one mapping whatever its case"));
            } else if (converted) {
                log.accept("Converted the domain mapping " + spellings.get(0) + " to " + name + ", the form requests carry it in");
            }
            if (why != null) {
                log.accept("Kept the domain mapping " + name + ", but no request can match it: " + why
                        + " Remove Domain in Domain Mappings removes it.");
            }
        });
    }

    /**
     * Writes the mappings to the project as its domain_ records, in name order, replacing the ones it held. The
     * project's other records are left as they are. newRecord makes an empty record (PersistedObject::persistedObject
     * in Burp).
     */
    void save(PersistedObject project, Supplier<PersistedObject> newRecord) {
        for (String key : project.childObjectKeys()) {
            if (key.startsWith("domain_")) project.deleteChildObject(key);
        }
        int index = 0;
        for (DomainConfig mapping : mappings.values()) {
            PersistedObject saved = newRecord.get();
            saved.setString("domain", mapping.getDomain());
            saved.setString("strategy", mapping.getStrategy().name());
            saved.setBoolean("enabled", mapping.isEnabled());
            List<GatewayConfig> gateways = mapping.getGateways();
            for (int i = 0; i < gateways.size(); i++) {
                PersistedObject gateway = newRecord.get();
                gateway.setString("url", gateways.get(i).getGatewayUrl());
                gateway.setString("region", gateways.get(i).getRegion());
                gateway.setInteger("weight", gateways.get(i).getWeight());
                saved.setChildObject("gateway_" + i, gateway);
            }
            project.setChildObject("domain_" + index++, saved);
        }
    }

    /** Whether a mapping's domain_ record says it is enabled. A record that says nothing is enabled. */
    static boolean savedEnabled(PersistedObject saved) {
        return !Boolean.FALSE.equals(saved.getBoolean("enabled"));
    }

    /**
     * Sets the enabled flag on every domain_ record of the mapping's host, in whatever case or form (its own script or
     * xn--) each was saved: a project saved by an earlier version can hold several, and the next load merges them (see
     * {@link #load}).
     *
     * @throws IllegalStateException when the project holds no record of the mapping; nothing is written
     */
    static void saveEnabled(PersistedObject project, DomainConfig mapping, boolean enabled) {
        String name = keptName(mapping.getDomain());
        boolean written = false;
        for (String key : project.childObjectKeys()) {
            if (!key.startsWith("domain_")) continue;
            var saved = project.getChildObject(key);
            String host = saved.getString("domain");
            if (host != null && name.equals(keptName(host))) {
                saved.setBoolean("enabled", enabled);
                project.setChildObject(key, saved);
                written = true;
            }
        }
        if (!written) throw new IllegalStateException("No project record exists for this mapping. The change was not applied.");
    }

    /** The child objects whose keys start with prefix, in the order of the index that follows it. */
    private static List<PersistedObject> children(PersistedObject parent, String prefix) {
        return parent.childObjectKeys().stream()
                .filter(key -> key.startsWith(prefix))
                .sorted(Comparator.<String>comparingLong(key -> index(key.substring(prefix.length())))
                        .thenComparing(Comparator.naturalOrder()))
                .map(parent::getChildObject)
                .toList();
    }

    private static long index(String suffix) {
        try {
            return Long.parseLong(suffix);
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE;
        }
    }
}
