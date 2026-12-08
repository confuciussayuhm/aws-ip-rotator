package burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** The one reading of a target URL that the UI, MCP creation, the listings by target and the gateway name share. */
class TargetTest {
    @Test void gatewayForAHostWithAnUnderscoreIsNamedAsTheUiNamesIt() {
        assertEquals("aws_ip_rotator_my_host_example_com", Target.parse("https://my_host.example.com/base").gatewayName());
        assertEquals("aws_ip_rotator_my_host_example_com", Target.parse("https://My_Host.example.com:8443/base/").gatewayName());
    }

    @Test void hostWithAnUnderscoreKeepsItsPortAndPath() {
        assertEquals(new Target("https", "my_host.example.com", 8443, "/base/"), Target.parse("https://My_Host.example.com:8443/base/"));
        assertEquals(new Target("http", "_dmarc.example.com", 80, ""), Target.parse("http://_dmarc.example.com"));
        assertEquals(Target.parse("https://my_host.example.com/base"), Target.parse("HTTPS://MY_HOST.example.com:443/base"));
    }

    @Test void ordinaryHostsExplicitPortsAndPathsParseAsBefore() {
        assertEquals(new Target("https", "target.example", 443, "/base"), Target.parse("https://target.example/base"));
        assertEquals(new Target("http", "a.b.example", 8080, ""), Target.parse("http://a.b.example:8080"));
        assertEquals(new Target("https", "target.example", 443, "/x/"), Target.parse("HTTPS://Target.Example:443/x/"));
        assertEquals(new Target("https", "[::1]", 8443, "/x"), Target.parse("https://[::1]:8443/x"));
        assertEquals(new Target("http", "10.0.0.1", 80, "/a%20b/"), Target.parse("http://10.0.0.1/a%20b/"));
    }

    @Test void aTargetWithoutItsPathIsItsSchemeHostAndAnyPortThatIsNotTheDefault() {
        assertEquals("https://target.example", Target.parse("HTTPS://Target.Example:443/base/").withoutPath().url());
        assertEquals("http://a.b.example:8080", Target.parse("http://a.b.example:8080/x/y").withoutPath().url());
        assertEquals("https://[::1]:8443", Target.parse("https://[::1]:8443/x").withoutPath().url());
        assertEquals("http://my_host.example.com", Target.parse("http://my_host.example.com").withoutPath().url());
        assertEquals(Target.parse("https://target.example"), Target.parse("https://target.example/base").withoutPath());
    }

    @Test void onlyATargetWithMoreThanASlashAfterItsHostHasAPath() {
        assertTrue(Target.parse("https://target.example/base").hasPath());
        assertTrue(Target.parseBackend("https://target.example/a/").hasPath());
        assertFalse(Target.parse("https://target.example").hasPath());
        assertFalse(Target.parse("https://target.example/").hasPath());
        assertFalse(Target.parseBackend("https://target.example/").hasPath());
    }

    @Test void aHostInAnotherScriptIsTakenInItsXnFormAndRefusedPercentEncoded() {
        for (String text : new String[]{"https://b%C3%BCcher.example", "https://b%C3%BCcher.example/", "https://b%C3%BCcher.example/base"}) {
            var e = assertThrows(IllegalArgumentException.class, () -> Target.parseBackend(text), text);
            assertEquals("Supply one literal HTTP(S) base URL without credentials, query or fragment.", e.getMessage(), text);
        }
        assertEquals(new Target("https", "xn--bcher-kva.example", 443, ""), Target.parseBackend("https://xn--bcher-kva.example"));
        assertEquals(new Target("https", "xn--bcher-kva.example", 443, ""), Target.parseBackend("https://XN--BCHER-KVA.example/"));
    }

    @Test void aPathInAnotherScriptIsTakenPercentEncoded() {
        assertEquals(new Target("https", "x.example", 443, "/%C3%BC"), Target.parseBackend("https://x.example/%C3%BC"));
        assertEquals(new Target("https", "xn--bcher-kva.example", 443, "/%C3%BC"), Target.parseBackend("https://xn--bcher-kva.example/%C3%BC"));
    }

    @Test void everyTargetThatIsRefusedGetsTheMessageMcpCreationGives() {
        for (String text : new String[]{"ftp://x.example", "https://u:p@x.example", "https://u:p@my_host.example.com",
                "https://x.example/?q=1", "https://x.example/#f", "https://my_host.example.com/?q=1", "x.example", "https:///base",
                "https://x.example:0", "https://x.example:65536", "https://my_host.example.com:65536", "https://x.example:/",
                "https://my_host.example.com:", "https://my_host.example.com:port", "https://my host.example.com",
                "https://my_host..example.com", "https://x.example/ü", "https://bücher.example",
                "https://x.example/" + "a".repeat(2048 - 18 + 1), null}) {
            var e = assertThrows(IllegalArgumentException.class, () -> Target.parse(text), text);
            assertEquals("Supply one literal HTTP(S) base URL without credentials, query or fragment.", e.getMessage(), text);
        }
    }
}
