package burp;

import burp.api.montoya.http.HttpMode;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

/** #1: the HTTP mode the rotator's handler gives Burp for a rewritten request is the client's own HTTP version. */
class UpstreamHttpModeTest {
    private static final String DOMAIN = "shop.example.com";
    private static final String GATEWAY = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";

    record Settings(boolean enabled, Map<String, DomainConfig> mappings, boolean preserveOriginalHost)
            implements GatewayDispatcher.Settings {}

    /** The mode the handler sends a request in, for a client request in this HTTP version. */
    private static HttpMode modeFor(String clientVersion) {
        DomainConfig mapping = new DomainConfig(DOMAIN);
        mapping.addGateway(new GatewayConfig(GATEWAY, "us-east-1"));
        var dispatcher = new GatewayDispatcher(new Settings(true, new ConcurrentHashMap<>(Map.of(DOMAIN, mapping)), false),
                new GatewayDispatcher.Log() {
                    @Override public void output(String message) {}
                    @Override public void error(String message) {}
                });
        var mode = new AtomicReference<HttpMode>();
        dispatcher.dispatch(new GatewayDispatcher.Request(true, DOMAIN, "/", clientVersion), (outbound, timeout) -> {
            mode.set(AwsIpRotatorExtension.httpMode(outbound.protocol()));
            return new GatewayDispatcher.Reply<>("answer", List.of("x-amzn-RequestId"));
        });
        return mode.get();
    }

    @Test void sendsAnHttp11RequestUpstreamInHttp1Mode() {
        assertEquals(HttpMode.HTTP_1, modeFor("HTTP/1.1"));
    }

    @Test void sendsAnHttp2RequestUpstreamInHttp2Mode() {
        assertEquals(HttpMode.HTTP_2, modeFor("HTTP/2"));
    }

    @Test void sendsAnHttp10RequestUpstreamInHttp1Mode() {
        assertEquals(HttpMode.HTTP_1, modeFor("HTTP/1.0"));
    }
}
