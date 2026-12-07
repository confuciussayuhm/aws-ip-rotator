package burp;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Sends a request for a mapped domain through one of that mapping's gateways and hands back the gateway's answer.
 * It owns the rewrite (stage path plus request path, Host, X-Original-Host, gateway host, port and scheme) and keeps
 * the client's own HTTP version upstream. It knows nothing of Burp: the {@link Sender} does the network part.
 * <p>
 * When a gateway gives no answer (the send throws, returns nothing, or, through an execute-api stage URL, returns
 * something that did not come through API Gateway), the request is tried again on another gateway of the same mapping,
 * up to {@link #MAX_ATTEMPTS} gateways in all. When none answers, the client gets a 502 naming the gateways tried.
 * The request is never sent un-rotated to its target. See docs/adr/0001-rotator-sends-and-retries-rotated-requests.md.
 */
final class GatewayDispatcher {
    static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(60);
    /** Attempts per request, each on a different gateway of the mapping; fewer when the mapping has fewer gateways. */
    static final int MAX_ATTEMPTS = 3;

    /** What the dispatcher reads from the rotator's configuration, on every request. */
    interface Settings {
        boolean enabled();
        Map<String, DomainConfig> mappings();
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
        static final String REQUEST_ID = "x-amzn-RequestId";
        static final List<String> REQUEST_ID_HEADERS = List.of(REQUEST_ID, "apigw-requestid");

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
    record Request(boolean secure, String host, String path, String httpVersion) {}

    /**
     * The HTTP version the rewritten request is sent upstream in: the client's own, so the gateway's response is already
     * in the version the client reads. Burp reports an HTTP/2 message as "HTTP/2"; anything else is sent as HTTP/1.
     */
    enum Protocol {
        HTTP_1, HTTP_2;

        static Protocol of(String httpVersion) {
            return httpVersion != null && httpVersion.trim().toUpperCase(java.util.Locale.ROOT).startsWith("HTTP/2") ? HTTP_2 : HTTP_1;
        }
    }

    /** The client's request, rewritten for one gateway. originalHost is null unless X-Original-Host is to be added. */
    record Outbound(String gatewayUrl, String host, int port, boolean https, String path, String hostHeader,
                    String originalHost, Protocol protocol) {}

    sealed interface Result<R> permits PassThrough, Answered, BadGateway {}

    /** Not the rotator's to send: let the request go on untouched. */
    record PassThrough<R>() implements Result<R> {}

    /** The gateway answered; the client gets this response. */
    record Answered<R>(R response) implements Result<R> {}

    /**
     * No gateway answered. The client gets this complete HTTP response (a 502 in its own HTTP version) instead, and the
     * request is never sent un-rotated to the target.
     */
    record BadGateway<R>(String response) implements Result<R> {}

    private final Settings settings;
    private final Log log;

    GatewayDispatcher(Settings settings, Log log) {
        this.settings = settings;
        this.log = log;
    }

    <R> Result<R> dispatch(Request request, Sender<R> sender) {
        DomainConfig mapping = activeMapping(request.host());
        if (mapping == null) return new PassThrough<>();
        List<Failure> failures = new ArrayList<>();
        try {
            // Burp passes the rotator's own sends back through this handler: a gateway host is never rotated again,
            // even when someone mapped it as a domain.
            if (isGatewayHost(request.host())) return new PassThrough<>();
            // One snapshot for the whole request: an edit of the mapping meanwhile cannot make a choice fail.
            List<GatewayConfig> gateways = mapping.getGateways();
            Set<GatewayConfig> tried = new HashSet<>();
            int attempts = Math.min(MAX_ATTEMPTS, gateways.size());
            for (int attempt = 1; attempt <= attempts; attempt++) {
                GatewayConfig gateway = mapping.chooseGateway(gateways, tried);
                if (gateway == null) break;
                tried.add(gateway);
                String error;
                try {
                    Outbound outbound = rewrite(request, gateway.getGatewayUrl());
                    log.output(rewritten(request, outbound, mapping.getStrategy()));
                    Reply<R> reply = sender.send(outbound, RESPONSE_TIMEOUT);
                    // Any response from API Gateway, a 5xx included, is the answer: the target may already have acted
                    // on the request, so it is never sent again.
                    if (reply != null && reply.answers(gateway)) return new Answered<>(reply.response());
                    error = reply == null ? "no response" : "not an API Gateway response";
                } catch (Exception e) {
                    error = describe(e);
                }
                failures.add(new Failure(gateway, error));
                log.error(String.format("[AWS IP Rotator] %s: attempt %d/%d through gateway %s failed: %s. Gateway URL: %s. %s",
                        request.host(), attempt, attempts, label(gateway), error, gateway.getGatewayUrl(),
                        attempt < attempts ? "Retrying on another gateway." : "The client got 502 Bad Gateway."));
            }
            if (failures.isEmpty()) {
                log.error("[AWS IP Rotator] " + request.host() + ": the domain mapping has no gateway to use now. "
                        + "The client got 502 Bad Gateway.");
            }
        } catch (RuntimeException e) {
            log.error("[AWS IP Rotator] " + request.host() + ": no gateway could be chosen: " + describe(e)
                    + ". The client got 502 Bad Gateway.");
        }
        return new BadGateway<>(badGateway(request.httpVersion(), failures));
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

    /** A gateway as an operator recognises it: its REST API id (or its URL, for any other URL) and its region. */
    private static String label(GatewayConfig gateway) {
        String apiId = GatewayConfig.apiId(gateway.getGatewayUrl());
        String region = gateway.getRegion() == null || gateway.getRegion().isBlank() ? "region unknown" : gateway.getRegion();
        return (apiId != null ? apiId : gateway.getGatewayUrl()) + " (" + region + ")";
    }

    /**
     * For a Burp that cannot take an answer from an extension (before 2026.4): the request rewritten for one gateway,
     * for Burp to send itself. Nothing is sent here: the first usable rewrite is the outcome, and Burp's own send of it
     * cannot be checked or retried.
     */
    Result<Outbound> route(Request request) {
        return dispatch(request, (outbound, timeout) -> new Reply<>(outbound, List.of(Reply.REQUEST_ID)));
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
                request.host(), outbound.hostHeader(), outbound.host(), versionLabel(request.httpVersion()), strategy);
    }

    /** The client's HTTP version as the rotator uses it upstream: HTTP/2, HTTP/1.0, or HTTP/1.1 for anything else. */
    private static String versionLabel(String clientVersion) {
        if (Protocol.of(clientVersion) == Protocol.HTTP_2) return "HTTP/2";
        return "HTTP/1.0".equalsIgnoreCase(clientVersion == null ? null : clientVersion.trim()) ? "HTTP/1.0" : "HTTP/1.1";
    }

    /**
     * A plain-text 502 whose status line is in the client's own HTTP version. The body names the rotator and each
     * gateway tried, as apiId (region), with its error.
     */
    static String badGateway(String clientVersion, List<Failure> failures) {
        StringBuilder body = new StringBuilder(
                "AWS IP Rotator could not get a response through an API Gateway for this request.\n");
        if (failures.isEmpty()) {
            body.append("No gateway of the domain mapping could be used.\n");
        } else {
            body.append("Gateways tried:\n");
            for (Failure f : failures) body.append("- ").append(label(f.gateway())).append(": ").append(f.error()).append('\n');
        }
        body.append("See Extensions > AWS IP Rotator > Errors in Burp.\n");
        String text = body.toString();
        int length = text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        return versionLabel(clientVersion) + " 502 Bad Gateway\r\n"
                + "Content-Type: text/plain; charset=utf-8\r\n"
                + "Content-Length: " + length + "\r\n"
                + "\r\n"
                + text;
    }

    /** The mapping that rotates requests to this host now, or null: master switch off, no mapping, paused or empty. */
    private DomainConfig activeMapping(String host) {
        if (host == null || !settings.enabled()) return null;
        DomainConfig mapping = null;
        for (Map.Entry<String, DomainConfig> entry : settings.mappings().entrySet()) {
            if (host.equalsIgnoreCase(entry.getKey())) {
                mapping = entry.getValue();
                break;
            }
        }
        return mapping != null && mapping.isEffective(true) ? mapping : null;
    }

    private boolean isGatewayHost(String host) {
        for (DomainConfig mapping : settings.mappings().values()) {
            for (GatewayConfig gateway : mapping.getGateways()) {
                if (gateway != null && host.equalsIgnoreCase(hostOf(gateway.getGatewayUrl()))) return true;
            }
        }
        return false;
    }

    private static String hostOf(String url) {
        try {
            return url == null ? null : URI.create(url).getHost();
        } catch (IllegalArgumentException e) {
            return null;
        }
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
        String stagePath = gateway.getRawPath().endsWith("/") ? gateway.getRawPath() : gateway.getRawPath() + "/";
        String path = request.path().startsWith("/") ? request.path().substring(1) : request.path();
        return new Outbound(gatewayUrl, gateway.getHost(), port, https, stagePath + path, gateway.getHost(),
                settings.preserveOriginalHost() ? request.host() : null, Protocol.of(request.httpVersion()));
    }
}
