package burp;

import com.google.gson.Gson;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Sends one request through each chosen gateway, built the way the rotator rewrites real traffic (stage path plus the
 * request path), and reports whether the target, API Gateway itself, or nobody answered. It never changes routing.
 */
final class GatewayProbe {
    static final int MAX_GATEWAYS = 32;
    static final int MAX_TIMEOUT_SECONDS = 20;
    static final int PREVIEW_CHARS = 200;
    static final int CONTENT_TYPE_CHARS = 128;
    static final int MAX_HEADERS = 20;
    static final int MAX_HEADER_VALUE = 4096;

    static final String SELECTION = "Supply either one domain or 1 to " + MAX_GATEWAYS + " gatewayUrls.";
    static final String GATEWAY_URLS =
            "Supply each gateway URL once, as https://<api-id>.execute-api.<region>.amazonaws.com/<stage>/.";
    static final String METHOD = "Supply method GET or HEAD.";
    static final String PATH = "Supply a path that starts with / and has no spaces, control characters or fragment (up to 2048 characters).";
    static final String TIMEOUT = "Supply timeoutSeconds from 1 to " + MAX_TIMEOUT_SECONDS + ".";
    static final String HEADERS = "Supply up to " + MAX_HEADERS + " headers as \"Name: value\", each name once, with printable "
            + "ASCII values up to " + MAX_HEADER_VALUE + " characters. Host, Connection, Content-Length, Transfer-Encoding, "
            + "Upgrade, TE, Trailer, Keep-Alive, Proxy-Connection and Expect are not allowed.";
    static final String NO_GATEWAYS = "This domain mapping has no gateways.";
    static final String TOO_MANY = "This domain mapping has more than " + MAX_GATEWAYS + " gateways; test them with gatewayUrls, "
            + MAX_GATEWAYS + " at a time.";

    private static final Pattern GATEWAY_URL = Pattern.compile(
            "https://([a-z0-9]{1,32})\\.execute-api\\.([a-z0-9]+(?:-[a-z0-9]+)*)\\.amazonaws\\.com(?:\\.cn)?/[A-Za-z0-9_-]{1,128}/?");
    private static final Pattern REQUEST_PATH = Pattern.compile("/[\\x21-\\x7E&&[^#]]{0,2047}");
    private static final Pattern AWS_ERROR = Pattern.compile("[A-Za-z]{1,64}");
    private static final Pattern HEADER_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}");
    private static final Pattern HEADER_VALUE = Pattern.compile("[\\x20-\\x7E\\t]{0," + MAX_HEADER_VALUE + "}");
    // Host must stay the gateway's; the rest belong to the connection or the message framing, which Burp manages.
    private static final Set<String> RESERVED_HEADERS = Set.of("host", "connection", "content-length", "transfer-encoding",
            "upgrade", "te", "trailer", "keep-alive", "proxy-connection", "expect");
    private static final Gson JSON = new Gson();

    /** A gateway to test: its proxy URL (stage path included) and region, if known. */
    record Gateway(String url, String region) {}

    /** A request header to add to every test request. */
    record Header(String name, String value) {}

    /**
     * What came back, or null from {@link Sender#send} when nothing did. awsError is the x-amzn-ErrorType header.
     * relayed is true when the response carries x-amzn-Remapped-* headers: API Gateway adds those only to a response it
     * relays from the target, so an error type on such a response is the target's own, not the gateway's.
     */
    record Reply(int status, String awsError, String contentType, int bodyLength, String body, boolean relayed) {
        Reply(int status, String awsError, String contentType, int bodyLength, String body) {
            this(status, awsError, contentType, bodyLength, body, false);
        }
    }

    interface Sender {
        Reply send(String url, String method, List<Header> headers, Duration timeout) throws Exception;
    }

    private record Result(String gatewayUrl, String region, String apiId, String status, Integer httpStatus, long elapsedMs,
                          String awsError, String targetAwsError, String contentType, Integer bodyLength, String bodyPreview,
                          String error) {}

    private final Sender sender;
    private final Duration grace;

    GatewayProbe(Sender sender) {
        this(sender, Duration.ofSeconds(3));
    }

    GatewayProbe(Sender sender, Duration grace) {
        this.sender = sender;
        this.grace = grace;
    }

    /** Parses explicit gateway URLs; only API Gateway execute-api stage URLs are accepted. */
    static List<Gateway> parse(String[] urls) {
        if (urls == null || urls.length == 0 || urls.length > MAX_GATEWAYS) throw new IllegalArgumentException(SELECTION);
        var seen = new HashSet<String>();
        var gateways = new ArrayList<Gateway>();
        for (String url : urls) {
            Matcher m = url == null ? null : GATEWAY_URL.matcher(url);
            if (m == null || !m.matches() || !seen.add(url)) throw new IllegalArgumentException(GATEWAY_URLS);
            gateways.add(new Gateway(url, m.group(2)));
        }
        return gateways;
    }

    /** Gateways of one domain mapping, in mapping order. */
    static List<Gateway> fromMapping(List<GatewayConfig> configs) {
        var seen = new HashSet<String>();
        var gateways = new ArrayList<Gateway>();
        for (GatewayConfig c : configs) {
            if (c.getGatewayUrl() != null && seen.add(c.getGatewayUrl())) gateways.add(new Gateway(c.getGatewayUrl(), c.getRegion()));
        }
        if (gateways.isEmpty()) throw new IllegalStateException(NO_GATEWAYS);
        if (gateways.size() > MAX_GATEWAYS) throw new IllegalStateException(TOO_MANY);
        return gateways;
    }

    /** Parses "Name: value" lines; surrounding whitespace is not part of the value, as in HTTP. */
    static List<Header> parseHeaders(String[] lines) {
        if (lines == null || lines.length == 0) return List.of();
        if (lines.length > MAX_HEADERS) throw new IllegalArgumentException(HEADERS);
        var seen = new HashSet<String>();
        var headers = new ArrayList<Header>();
        for (String line : lines) {
            int colon = line == null ? -1 : line.indexOf(':');
            if (colon <= 0) throw new IllegalArgumentException(HEADERS);
            String name = line.substring(0, colon);
            String value = line.substring(colon + 1).strip();
            String key = name.toLowerCase(Locale.ROOT);
            if (!HEADER_NAME.matcher(name).matches() || !HEADER_VALUE.matcher(value).matches()
                    || RESERVED_HEADERS.contains(key) || !seen.add(key)) {
                throw new IllegalArgumentException(HEADERS);
            }
            headers.add(new Header(name, value));
        }
        return List.copyOf(headers);
    }

    String run(String domain, List<Gateway> gateways, String method, String path, int timeoutSeconds) {
        return run(domain, gateways, method, path, List.of(), timeoutSeconds);
    }

    String run(String domain, List<Gateway> gateways, String method, String path, List<Header> headers, int timeoutSeconds) {
        if (!"GET".equals(method) && !"HEAD".equals(method)) throw new IllegalArgumentException(METHOD);
        if (path == null || !REQUEST_PATH.matcher(path).matches()) throw new IllegalArgumentException(PATH);
        if (timeoutSeconds < 1 || timeoutSeconds > MAX_TIMEOUT_SECONDS) throw new IllegalArgumentException(TIMEOUT);
        if (gateways.isEmpty() || gateways.size() > MAX_GATEWAYS) throw new IllegalArgumentException(SELECTION);
        Duration timeout = Duration.ofSeconds(timeoutSeconds);

        ExecutorService pool = Executors.newFixedThreadPool(gateways.size(), r -> {
            Thread t = new Thread(r, "rotator-gateway-test");
            t.setDaemon(true);
            return t;
        });
        try {
            var futures = new ArrayList<Future<Result>>();
            for (Gateway g : gateways) futures.add(pool.submit(() -> probe(g, method, path, headers, timeout)));
            long deadline = System.nanoTime() + timeout.plus(grace).toNanos();
            var results = new ArrayList<Result>();
            for (int i = 0; i < gateways.size(); i++) {
                results.add(await(futures.get(i), gateways.get(i), deadline, timeout));
            }
            Map<String, Object> out = new LinkedHashMap<>();
            if (domain != null) out.put("domain", domain);
            out.put("method", method);
            out.put("path", path);
            if (!headers.isEmpty()) out.put("headerNames", headers.stream().map(Header::name).toList());
            out.put("results", results);
            return JSON.toJson(out);
        } finally {
            pool.shutdownNow();
        }
    }

    private static Result await(Future<Result> future, Gateway g, long deadline, Duration timeout) {
        try {
            return future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            return noResponse(g, timeout.toMillis(), "Timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            future.cancel(true);
            throw new IllegalStateException("Gateway test interrupted.");
        } catch (ExecutionException e) {
            return noResponse(g, 0, "SendFailed");
        }
    }

    private Result probe(Gateway g, String method, String path, List<Header> headers, Duration timeout) {
        long started = System.nanoTime();
        Reply reply;
        try {
            reply = sender.send(requestUrl(g.url(), path), method, headers, timeout);
        } catch (Exception e) {
            return noResponse(g, elapsedMs(started), "SendFailed");
        }
        long elapsed = elapsedMs(started);
        if (reply == null) return noResponse(g, elapsed, elapsed >= timeout.toMillis() - 100 ? "Timeout" : "NoResponse");
        String awsError = awsError(reply.awsError());
        String body = reply.body() == null ? "" : reply.body();
        boolean gatewayError = awsError != null && !reply.relayed();
        return new Result(g.url(), region(g), apiId(g.url()), gatewayError ? "AWS_ERROR" : "RESPONDED", reply.status(), elapsed,
                gatewayError ? awsError : null, gatewayError ? null : awsError, clip(reply.contentType(), CONTENT_TYPE_CHARS),
                Math.max(0, reply.bodyLength()), body.isEmpty() ? null : clip(body, PREVIEW_CHARS), null);
    }

    /** The gateway's stage path, then the request path without its leading slash, as the rotator's HTTP handler builds it. */
    static String requestUrl(String gatewayUrl, String path) {
        String base = gatewayUrl.endsWith("/") ? gatewayUrl : gatewayUrl + "/";
        return base + path.substring(1);
    }

    private static Result noResponse(Gateway g, long elapsed, String error) {
        return new Result(g.url(), region(g), apiId(g.url()), "NO_RESPONSE", null, elapsed, null, null, null, null, null, error);
    }

    private static String region(Gateway g) {
        return g.region() == null || g.region().isBlank() ? null : g.region();
    }

    private static String apiId(String url) {
        Matcher m = GATEWAY_URL.matcher(url);
        return m.matches() ? m.group(1) : null;
    }

    // API Gateway sends values like "ForbiddenException" or "ForbiddenException:http://internal.amazon.com/...".
    static String awsError(String header) {
        if (header == null || header.isBlank()) return null;
        String code = header.split(":", 2)[0].trim();
        return AWS_ERROR.matcher(code).matches() ? code : "AwsError";
    }

    private static String clip(String value, int max) {
        if (value == null) return null;
        String printable = value.replaceAll("[\\p{Cntrl}&&[^\\n\\t]]", " ");
        if (printable.length() <= max) return printable;
        return printable.substring(0, Character.isHighSurrogate(printable.charAt(max - 1)) ? max - 1 : max);
    }

    private static long elapsedMs(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }
}
