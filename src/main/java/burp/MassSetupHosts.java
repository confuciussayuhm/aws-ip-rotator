package burp;

import burp.api.montoya.http.HttpService;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The hosts of the requests sent to mass gateway setup, each with the target its gateways are made for. A target is
 * read from the request's scheme, host and port by the same parser as a URL typed into the Create Gateway dialog, so
 * mass setup makes and names a gateway exactly as that dialog would.
 */
record MassSetupHosts(List<Host> hosts, List<Skipped> skipped) {
    /** A host mass setup can make gateways for: the name of its domain mapping and the target its gateways proxy to. */
    record Host(String domain, Target target) {}

    /** A host mass setup makes no gateway for, and why. */
    record Skipped(String host, String reason) {}

    /**
     * Reads the services of the selected requests. Each host comes once, whatever case its requests write it in, in the
     * order first seen. Its target uses HTTPS and that request's port when any of its requests used HTTPS, else the port
     * of its first request. A null service, or one with no host, names nothing and is passed over.
     */
    static MassSetupHosts of(List<? extends HttpService> services) {
        Map<String, HttpService> byHost = new LinkedHashMap<>();
        for (HttpService service : services) {
            if (service == null || service.host() == null || service.host().isEmpty()) continue;
            // In lower case, as Burp writes it: the target parser below takes only an ASCII host, whose mapping is named
            // by that, and refuses one in another script, which then is skipped under the name Burp gave it.
            String domain = service.host().toLowerCase(Locale.ROOT);
            if (!byHost.containsKey(domain) || service.secure()) byHost.put(domain, service);
        }
        List<Host> hosts = new ArrayList<>();
        List<Skipped> skipped = new ArrayList<>();
        for (Map.Entry<String, HttpService> entry : byHost.entrySet()) {
            String domain = entry.getKey();
            String url = url(entry.getValue());
            try {
                hosts.add(new Host(domain, Target.parse(url)));
            } catch (IllegalArgumentException e) {
                skipped.add(new Skipped(domain, url + " is no HTTP(S) URL the Create Gateway dialog accepts, so no gateway is made for this host."));
            }
        }
        return new MassSetupHosts(hosts, skipped);
    }

    /** Names each host mass setup skipped, with the reason, after the rest of a message. */
    static void appendSkipped(StringBuilder message, List<Skipped> skipped) {
        if (skipped.isEmpty()) return;
        message.append("\n\nSkipped, no gateway made:");
        for (Skipped host : skipped) message.append("\n- ").append(host.host()).append(": ").append(host.reason());
    }

    /**
     * The URL of a request's service: its scheme and host, and its port when that is not the scheme's default. A host
     * with a colon is written in brackets, as a URL writes an IPv6 address; only an IPv6 address then parses, so the
     * colon of any other host can never be read as the start of a port.
     */
    private static String url(HttpService service) {
        String host = service.host();
        if (host.indexOf(':') >= 0 && !host.startsWith("[")) host = "[" + host + "]";
        return Target.origin(service.secure() ? "https" : "http", host, service.port());
    }
}
