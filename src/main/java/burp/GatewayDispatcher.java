package burp;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Sends a request for a mapped domain through one of that mapping's gateways and hands back the gateway's answer.
 * It owns the rewrite (stage path plus request path, Host, X-Original-Host, gateway host, port and scheme) and keeps
 * the client's own HTTP version upstream. It knows nothing of Burp: the {@link Sender} does the network part.
 * <p>
 * When a gateway gives no answer (the send throws, returns nothing, or, through an execute-api stage URL, returns
 * something that did not come through API Gateway), the request is tried again on another gateway of the same mapping,
 * up to {@link #MAX_ATTEMPTS} gateways in all. When none answers, the client gets a 502 naming the gateways tried; when
 * the mapping has no gateways, a 502 saying so. While the mapping is on, its requests are never sent un-rotated to
 * their target. See docs/adr/0001-rotator-sends-and-retries-rotated-requests.md.
 */
final class GatewayDispatcher {
    static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(60);
    /** Attempts per request, each on a different gateway of the mapping; fewer when the mapping has fewer gateways. */
    static final int MAX_ATTEMPTS = 3;
    /** How to reach the target of a mapping that has no gateways. */
    private static final String EMPTY_ADVICE =
            "Add a gateway to the mapping, or pause or remove the mapping to send its requests to the target directly.";

    /** What the dispatcher reads from the rotator's configuration, on every request. */
    interface Settings {
        boolean enabled();
        MappingStore mappings();
        boolean preserveOriginalHost();
    }

    interface Log {
        void output(String message);
        void error(String message);
    }

    /** Sends the rewritten request; returns what came back, or null when nothing did. */
    interface Sender<R> {
        Reply<R> send(Outbound outbound, Duration timeout) throws Exception;
    }

    /**
     * A response to a rotated request, with the names of its headers (in any case: HTTP/2 sends them in lower case).
     * Through an execute-api stage URL, the rotator relays it only when it came through API Gateway: every response
     * from API Gateway, the target's relayed answer and the gateway's own errors alike, carries its request id
     * (x-amzn-RequestId from a REST API, apigw-requestid from an HTTP API). A response without one did not come from
     * the gateway: it is Burp's own error page for a send that failed (status 200, "An unknown error occurred."), so
     * the rotator counts it as a failed attempt, not an answer. Through any other gateway URL (a custom domain name,
     * another proxy) nothing is known of its headers, so any response is the answer.
     */
    record Reply<R>(R response, List<String> headerNames) {
        static final List<String> REQUEST_ID_HEADERS = List.of("x-amzn-RequestId", "apigw-requestid");

        /** Whether this is the answer of the gateway it was sent through, rather than a failed send. */
        boolean answers(GatewayConfig gateway) {
            return !gateway.isExecuteApiStage() || throughApiGateway();
        }

        private boolean throughApiGateway() {
            return headerNames != null && headerNames.stream()
                    .anyMatch(name -> REQUEST_ID_HEADERS.stream().anyMatch(name::equalsIgnoreCase));
        }
    }

    /** The parts of the client's request the rotator decides on. path includes the query string. */
    record Request(boolean secure, String host, String path, HttpVersion version) {
        /** httpVersion as Burp reports it, read once here. */
        Request(boolean secure, String host, String path, String httpVersion) {
            this(secure, host, path, HttpVersion.of(httpVersion));
        }
    }

    /**
     * The client's HTTP version as the rotator uses it: in the 502's status line, and for the {@link Protocol} it sends
     * the request upstream in. Burp reports an HTTP/2 message as "HTTP/2"; anything but HTTP/1.0 counts as HTTP/1.1.
     */
    enum HttpVersion {
        HTTP_1_0("HTTP/1.0"), HTTP_1_1("HTTP/1.1"), HTTP_2("HTTP/2");

        private final String label;

        HttpVersion(String label) {
            this.label = label;
        }

        static HttpVersion of(String reported) {
            String version = reported == null ? "" : reported.trim().toUpperCase(java.util.Locale.ROOT);
            if (version.startsWith("HTTP/2")) return HTTP_2;
            return version.equals("HTTP/1.0") ? HTTP_1_0 : HTTP_1_1;
        }

        Protocol protocol() {
            return this == HTTP_2 ? Protocol.HTTP_2 : Protocol.HTTP_1;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    /**
     * The HTTP version the rewritten request is sent upstream in: the client's own, so the gateway's response is already
     * in the version the client reads. HTTP/1.0 and HTTP/1.1 both go as HTTP/1.
     */
    enum Protocol { HTTP_1, HTTP_2 }

    /**
     * The client's request, rewritten for one gateway: sent to host, which is also its Host header. originalHost is null
     * unless X-Original-Host is to be added.
     */
    record Outbound(String host, int port, boolean https, String path, String originalHost, Protocol protocol) {}

    sealed interface Result<R> permits PassThrough, Answered, BadGateway {}

    /** Not the rotator's to send: let the request go on untouched. */
    record PassThrough<R>() implements Result<R> {}

    /** The gateway answered; the client gets this response. */
    record Answered<R>(R response) implements Result<R> {}

    /**
     * No gateway answered: each gateway tried, with why it gave no answer (none when no gateway could be used).
     * emptyMapping names the mapping when it had no gateways at all, and is null otherwise. The client gets
     * {@link #response()} instead, and the request is never sent un-rotated to the target.
     */
    record BadGateway<R>(HttpVersion version, List<Failure> failures, String emptyMapping) implements Result<R> {
        BadGateway {
            failures = List.copyOf(failures);
        }

        /**
         * The complete plain-text 502, its status line in the client's own HTTP version. The body names the rotator and
         * each gateway tried, as apiId (region), with its error.
         */
        String response() {
            StringBuilder body = new StringBuilder(
                    "AWS IP Rotator could not get a response through an API Gateway for this request.\n");
            if (emptyMapping != null) {
                body.append("The domain mapping ").append(emptyMapping).append(" has no gateways. ").append(EMPTY_ADVICE)
                        .append('\n');
            } else if (failures.isEmpty()) {
                body.append("No gateway of the domain mapping could be used.\n");
            } else {
                body.append("Gateways tried:\n");
                for (Failure f : failures) body.append("- ").append(f.gateway().label()).append(": ").append(f.error()).append('\n');
            }
            body.append("See Extensions > AWS IP Rotator > Errors in Burp.\n");
            String text = body.toString();
            int length = text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
            return version + " 502 Bad Gateway\r\n"
                    + "Content-Type: text/plain; charset=utf-8\r\n"
                    + "Content-Length: " + length + "\r\n"
                    + "\r\n"
                    + text;
        }
    }

    private final Settings settings;
    private final Log log;

    GatewayDispatcher(Settings settings, Log log) {
        this.settings = settings;
        this.log = log;
    }

    <R> Result<R> dispatch(Request request, Sender<R> sender) {
        DomainConfig mapping = mappingToRotate(request.host());
        if (mapping == null) return new PassThrough<>();
        Attempts attempts = new Attempts(request, mapping);
        for (GatewayConfig gateway = attempts.next(); gateway != null; gateway = attempts.next()) {
            String error;
            try {
                Reply<R> reply = sender.send(attempts.outboundFor(gateway), RESPONSE_TIMEOUT);
                // The gateway's answer, a 5xx included, is final: the target may already have acted on the request, so
                // it is never sent again.
                if (reply != null && reply.answers(gateway)) return new Answered<>(reply.response());
                error = reply == null ? "no response" : "not an API Gateway response";
            } catch (Exception e) {
                error = describe(e);
            }
            attempts.failed(gateway, error);
        }
        return new BadGateway<>(request.version(), attempts.failures(), attempts.emptyMapping());
    }

    /**
     * For a Burp that cannot take an answer from an extension (before 2026.4): where Burp is to send the request itself.
     * Nothing is sent here: the first usable rewrite is the route, and Burp's own send of it cannot be checked or retried.
     */
    Route route(Request request) {
        DomainConfig mapping = mappingToRotate(request.host());
        if (mapping == null) return new Route.Untouched();
        Attempts attempts = new Attempts(request, mapping);
        for (GatewayConfig gateway = attempts.next(); gateway != null; gateway = attempts.next()) {
            try {
                return new Route.Rewritten(attempts.outboundFor(gateway));
            } catch (RuntimeException e) {
                attempts.failed(gateway, describe(e));
            }
        }
        return new Route.Nowhere();
    }

    /** Where a Burp before 2026.4 is to send a request itself: see {@link #route}. */
    sealed interface Route {
        /** Not the rotator's to send: Burp sends it on untouched. */
        record Untouched() implements Route {}

        /** Burp sends this rewrite of the request. */
        record Rewritten(Outbound outbound) implements Route {}

        /** No gateway could be used: Burp sends it to no host at all, so it never reaches its target un-rotated. */
        record Nowhere() implements Route {}
    }

    /** The mapping that rotates this host's requests now, or null when they are not the rotator's to send. */
    private DomainConfig mappingToRotate(String host) {
        DomainConfig mapping = activeMapping(host);
        // Burp passes the rotator's own sends back through this handler: a gateway host is never rotated again, even
        // when someone mapped it as a domain.
        return mapping == null || isGatewayHost(host) ? null : mapping;
    }

    /**
     * The gateways one request is tried on, up to {@link #MAX_ATTEMPTS} and each different, chosen one at a time by the
     * mapping's strategy from one snapshot of its gateways: an edit of the mapping meanwhile cannot make a choice fail.
     * It logs each rewrite, each failed attempt, and why no gateway was left to try.
     */
    private final class Attempts {
        private final Request request;
        private final DomainConfig mapping;
        private final Set<GatewayConfig> tried = new HashSet<>();
        private final List<Failure> failures = new ArrayList<>();
        private List<GatewayConfig> gateways;
        private int attempt;
        private int max;

        Attempts(Request request, DomainConfig mapping) {
            this.request = request;
            this.mapping = mapping;
        }

        /** The next gateway to try, or null when none is left: every attempt made, or no gateway could be chosen. */
        GatewayConfig next() {
            try {
                if (gateways == null) {
                    gateways = mapping.getGateways();
                    max = Math.min(MAX_ATTEMPTS, gateways.size());
                    if (gateways.isEmpty()) {
                        log.error("[AWS IP Rotator] " + request.host() + ": the domain mapping " + mapping.getDomain()
                                + " has no gateways, so the request was not sent. " + EMPTY_ADVICE);
                        return null;
                    }
                }
                GatewayConfig gateway = attempt < max ? mapping.chooseGateway(gateways, tried) : null;
                if (gateway == null) {
                    if (failures.isEmpty()) {
                        log.error("[AWS IP Rotator] " + request.host() + ": the domain mapping has no gateway to use now. "
                                + "The client got 502 Bad Gateway.");
                    }
                    return null;
                }
                tried.add(gateway);
                attempt++;
                return gateway;
            } catch (RuntimeException e) {
                log.error("[AWS IP Rotator] " + request.host() + ": no gateway could be chosen: " + describe(e)
                        + ". The client got 502 Bad Gateway.");
                return null;
            }
        }

        /** The request rewritten for gateway, and logged. Throws IllegalArgumentException for an unusable gateway URL. */
        Outbound outboundFor(GatewayConfig gateway) {
            Outbound outbound = rewrite(request, gateway.getGatewayUrl());
            log.output(rewritten(request, outbound, mapping.getStrategy()));
            return outbound;
        }

        void failed(GatewayConfig gateway, String error) {
            failures.add(new Failure(gateway, error));
            log.error(String.format("[AWS IP Rotator] %s: attempt %d/%d through gateway %s failed: %s. Gateway URL: %s. %s",
                    request.host(), attempt, max, gateway.label(), error, gateway.getGatewayUrl(),
                    attempt < max ? "Retrying on another gateway." : "The client got 502 Bad Gateway."));
        }

        List<Failure> failures() {
            return failures;
        }

        /** The mapping's domain when it had no gateways to try, or null. */
        String emptyMapping() {
            return gateways != null && gateways.isEmpty() ? mapping.getDomain() : null;
        }
    }

    /** A gateway that was tried and did not answer, and why. */
    record Failure(GatewayConfig gateway, String error) {}

    /** The exception's class and message, then its root cause's, on one line. */
    private static String describe(Exception e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        String text = root == e ? e.toString() : e + " (caused by " + root + ")";
        return text.replaceAll("\\p{Cntrl}", " ");
    }

    private static String rewritten(Request request, Outbound outbound, DomainConfig.RotationStrategy strategy) {
        return String.format("""
                [AWS IP Rotator] Request Rewritten:
                  Original: %s://%s%s
                  Gateway:  %s://%s%s
                  Host Header: %s -> %s
                  SNI: %s (auto-set by Montoya API)
                  HTTP version: %s (as the client sent it)
                  Strategy: %s""",
                request.secure() ? "https" : "http", request.host(), request.path(),
                outbound.https() ? "https" : "http", outbound.host(), outbound.path(),
                request.host(), outbound.host(), outbound.host(), request.version(), strategy);
    }

    /**
     * The mapping that rotates requests to this host now, or null: master switch off, no mapping, or paused. A mapping
     * that is on but has no gateways is returned too: its requests are refused, never passed through.
     */
    private DomainConfig activeMapping(String host) {
        if (host == null || !settings.enabled()) return null;
        DomainConfig mapping = settings.mappings().find(host);
        return mapping != null && mapping.isEnabled() ? mapping : null;
    }

    private boolean isGatewayHost(String host) {
        for (DomainConfig mapping : settings.mappings().all()) {
            for (GatewayConfig gateway : mapping.getGateways()) {
                if (gateway != null && host.equalsIgnoreCase(gateway.host())) return true;
            }
        }
        return false;
    }

    /** Throws IllegalArgumentException for a gateway URL that is not an absolute http or https URL with a host. */
    private Outbound rewrite(Request request, String gatewayUrl) {
        URI gateway = URI.create(gatewayUrl);
        String scheme = gateway.getScheme();
        if (gateway.getHost() == null || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))) {
            throw new IllegalArgumentException("unusable gateway URL");
        }
        boolean https = "https".equalsIgnoreCase(scheme);
        int port = gateway.getPort() != -1 ? gateway.getPort() : https ? 443 : 80;
        String path = GatewayConfig.underStage(gateway.getRawPath(), request.path());
        return new Outbound(gateway.getHost(), port, https, path, settings.preserveOriginalHost() ? request.host() : null,
                request.version().protocol());
    }
}
