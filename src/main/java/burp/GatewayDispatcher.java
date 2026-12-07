package burp;

import java.net.URI;
import java.time.Duration;
import java.util.Map;

/**
 * Sends a request for a mapped domain through one of that mapping's gateways and hands back the gateway's answer.
 * It owns the rewrite (stage path plus request path, Host, X-Original-Host, gateway host, port and scheme) and keeps
 * the client's own HTTP version upstream. It knows nothing of Burp: the {@link Sender} does the network part.
 */
final class GatewayDispatcher {
    static final Duration RESPONSE_TIMEOUT = Duration.ofSeconds(60);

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

    /** Sends the rewritten request; returns the response, or null when nothing came back. */
    interface Sender<R> {
        R send(Outbound outbound, Duration timeout) throws Exception;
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

    static final String BAD_GATEWAY_BODY = "AWS IP Rotator could not get a response through an API Gateway for this request. "
            + "See Extensions > AWS IP Rotator > Errors in Burp.\n";

    private final Settings settings;
    private final Log log;

    GatewayDispatcher(Settings settings, Log log) {
        this.settings = settings;
        this.log = log;
    }

    <R> Result<R> dispatch(Request request, Sender<R> sender) {
        DomainConfig mapping = activeMapping(request.host());
        if (mapping == null) return new PassThrough<>();
        String gatewayUrl = null;
        try {
            // Burp passes the rotator's own sends back through this handler: a gateway host is never rotated again,
            // even when someone mapped it as a domain.
            if (isGatewayHost(request.host())) return new PassThrough<>();
            gatewayUrl = mapping.getNextGatewayUrl();
            if (gatewayUrl == null) return new PassThrough<>();
            Outbound outbound = rewrite(request, gatewayUrl);
            log.output(rewritten(request, outbound, mapping.getStrategy()));
            R response = sender.send(outbound, RESPONSE_TIMEOUT);
            if (response != null) return new Answered<>(response);
            log.error(failure(request, gatewayUrl, "no response"));
        } catch (Exception e) {
            log.error(failure(request, gatewayUrl, e.getClass().getSimpleName() + ": " + e.getMessage()));
        }
        return new BadGateway<>(badGateway(request.httpVersion()));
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

    private static String failure(Request request, String gatewayUrl, String cause) {
        return "[AWS IP Rotator] No response for " + request.host() + " through gateway "
                + (gatewayUrl == null ? "(none chosen)" : gatewayUrl) + ": " + cause + ". The client got 502 Bad Gateway.";
    }

    /** A plain-text 502 whose status line is in the client's own HTTP version. */
    static String badGateway(String clientVersion) {
        String version = versionLabel(clientVersion);
        int length = BAD_GATEWAY_BODY.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        return version + " 502 Bad Gateway\r\n"
                + "Content-Type: text/plain; charset=utf-8\r\n"
                + "Content-Length: " + length + "\r\n"
                + "\r\n"
                + BAD_GATEWAY_BODY;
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
