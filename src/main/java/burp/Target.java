package burp;

import java.net.URI;
import java.util.Locale;

/**
 * A target URL as the rotator reads it: http or https, a host, a port and a path, with no credentials, query or
 * fragment. Two URLs are the same target when these are equal; the scheme and host are compared in lower case and a
 * missing port is the scheme's default.
 */
record Target(String scheme, String host, int port, String rawPath) {
    static Target parse(String text) {
        URI uri = URI.create(text);
        String scheme = uri.getScheme();
        String authority = uri.getRawAuthority();
        // java.net.URI reads a host only in RFC 2396's grammar, which has no underscore, while DNS names and
        // java.net.URL allow one. Read the authority again with each underscore standing in for a letter.
        URI server = uri.getHost() == null && authority != null && authority.indexOf('_') >= 0
                ? URI.create("//" + authority.replace('_', 'x')) : uri;
        if (!("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                || server.getHost() == null || server.getRawUserInfo() != null || uri.getRawQuery() != null
                || uri.getRawFragment() != null || server.getPort() == 0 || server.getPort() > 65535
                || authority.endsWith(":")) {
            throw new IllegalArgumentException("Expected a literal HTTP(S) backend URL");
        }
        // With no user info, the authority starts with the host, underscores included.
        String host = authority.substring(0, server.getHost().length());
        String protocol = scheme.toLowerCase(Locale.ROOT);
        int defaultPort = protocol.equals("https") ? 443 : 80;
        int port = server.getPort() == -1 ? defaultPort : server.getPort();
        return new Target(protocol, host.toLowerCase(Locale.ROOT), port, uri.getRawPath());
    }

    /** The REST API name this extension gives a gateway for this target: aws_ip_rotator_ and the host with dots as underscores. */
    String gatewayName() {
        return "aws_ip_rotator_" + host.replace('.', '_');
    }
}
