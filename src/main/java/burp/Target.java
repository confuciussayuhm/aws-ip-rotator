package burp;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * A target URL as the rotator reads it: http or https, a host, a port and a path, with no credentials, query or
 * fragment. Two URLs are the same target when these are equal; the scheme and host are compared in lower case and a
 * missing port is the scheme's default.
 */
record Target(String scheme, String host, int port, String rawPath) {
    /** Why a text is no target, in the UI and over MCP alike. It never repeats the text. */
    static final String INVALID = "Supply one literal HTTP(S) base URL without credentials, query or fragment.";

    /** @throws IllegalArgumentException with {@link #INVALID} when text is no target */
    static Target parse(String text) {
        // A literal URL: printable ASCII, at most 2048 characters. A path in another script is percent-encoded. A host in
        // another script is written in its xn-- form: java.net.URI reads no host from a percent-encoded one.
        if (text == null || text.length() > 2048 || !text.chars().allMatch(c -> c >= 33 && c <= 126)) {
            throw new IllegalArgumentException(INVALID);
        }
        URI uri;
        try {
            uri = new URI(text);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException(INVALID);
        }
        String scheme = uri.getScheme();
        String authority = uri.getRawAuthority();
        // java.net.URI reads a host only in RFC 2396's grammar, which has no underscore, while DNS names and
        // java.net.URL allow one. Read the authority again with each underscore standing in for a letter.
        URI readableAuthority = uri.getHost() == null && authority != null && authority.indexOf('_') >= 0
                ? URI.create("//" + authority.replace('_', 'x')) : uri;
        if (!("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                || readableAuthority.getHost() == null || readableAuthority.getRawUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null
                || readableAuthority.getPort() == 0 || readableAuthority.getPort() > 65535 || authority.endsWith(":")) {
            throw new IllegalArgumentException(INVALID);
        }
        // With no user info, the authority starts with the host, underscores included.
        String host = authority.substring(0, readableAuthority.getHost().length());
        String protocol = scheme.toLowerCase(Locale.ROOT);
        int port = readableAuthority.getPort() == -1 ? defaultPort(protocol) : readableAuthority.getPort();
        return new Target(protocol, host.toLowerCase(Locale.ROOT), port, uri.getRawPath());
    }

    /**
     * The target a gateway created for text proxies to. Creation removes one terminal slash before it appends
     * /{proxy}, so text with and without that slash names the same backend.
     *
     * @throws IllegalArgumentException with {@link #INVALID} when text is no target
     */
    static Target parseBackend(String text) {
        return parse(text != null && text.endsWith("/") ? text.substring(0, text.length() - 1) : text);
    }

    /**
     * Whether the target names a path on its host, more than the slash after it. A mapping is for a whole host, so the
     * rotator makes gateways for none of them and maps no gateway made for one.
     */
    boolean hasPath() {
        return !rawPath.isEmpty() && !rawPath.equals("/");
    }

    /** The same scheme, host and port with no path: the target the rotator makes a gateway for. */
    Target withoutPath() {
        return new Target(scheme, host, port, "");
    }

    /**
     * For a target that names a path: the path, its host, and why the rotator uses a gateway only for the whole host.
     * Every message about a path the rotator does not use says it with this. Null when the target names no path.
     */
    String pathAndWhy() {
        return hasPath() ? "the path " + rawPath + " of " + withoutPath().url() + ": a domain mapping sends every path of its "
                + "host through each of its gateways, so a gateway serves a whole host" : null;
    }

    /** The target as a URL: {@link #origin}, then the path. */
    String url() {
        return origin(scheme, host, port) + rawPath;
    }

    /** scheme://host, then :port when it is not the default port of scheme, http or https in lower case. */
    static String origin(String scheme, String host, int port) {
        return scheme + "://" + host + (port == defaultPort(scheme) ? "" : ":" + port);
    }

    private static int defaultPort(String scheme) {
        return scheme.equals("https") ? 443 : 80;
    }

    /** The REST API name this extension gives a gateway for this target: aws_ip_rotator_ and the host with dots as underscores. */
    String gatewayName() {
        return "aws_ip_rotator_" + host.replace('.', '_');
    }
}
