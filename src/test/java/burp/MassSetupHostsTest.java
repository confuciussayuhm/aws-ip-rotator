package burp;

import burp.api.montoya.http.HttpService;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/** Mass gateway setup reads the selected requests' services into targets the way the Create Gateway dialog reads a URL. */
class MassSetupHostsTest {
    /** A request's service as Burp hands it over: a host, a port and whether it is TLS. */
    private record Service(String host, int port, boolean secure) implements HttpService {
        @Override public String ipAddress() { throw new UnsupportedOperationException("no lookups in tests"); }
    }

    @Test void aRequestsHostGetsTheTargetAndGatewayNameCreateGatewayGivesIt() {
        var setup = MassSetupHosts.of(List.of(new Service("API.Example.com", 443, true)));

        assertEquals(List.of(), setup.skipped());
        assertEquals(1, setup.hosts().size());
        var host = setup.hosts().get(0);
        assertEquals("api.example.com", host.domain());
        assertEquals("https://api.example.com", host.target().url());
        assertEquals("aws_ip_rotator_api_example_com", AwsIpRotatorManager.gatewayName(host.target().url()));
    }

    @Test void aPortThatIsNotTheSchemesDefaultStaysInTheTarget() {
        var setup = MassSetupHosts.of(List.of(new Service("plain.example", 8080, false), new Service("tls.example", 8443, true),
                new Service("odd.example", 443, false)));

        assertEquals(List.of("http://plain.example:8080", "https://tls.example:8443", "http://odd.example:443"),
                setup.hosts().stream().map(h -> h.target().url()).toList());
        assertEquals("aws_ip_rotator_plain_example", AwsIpRotatorManager.gatewayName(setup.hosts().get(0).target().url()));
    }

    @Test void aHostTheTargetParserRejectsIsSkippedWithTheReasonAndGetsNoTarget() {
        var setup = MassSetupHosts.of(List.of(new Service("exa mple.com", 443, true), new Service("ok.example", 443, true),
                new Service("bücher.example", 8080, false)));

        assertEquals(List.of("ok.example"), setup.hosts().stream().map(MassSetupHosts.Host::domain).toList());
        assertEquals(List.of(
                new MassSetupHosts.Skipped("exa mple.com", "https://exa mple.com is no HTTP(S) URL the Create Gateway dialog "
                        + "accepts, so no gateway is made for this host."),
                new MassSetupHosts.Skipped("bücher.example", "http://bücher.example:8080 is no HTTP(S) URL the Create Gateway "
                        + "dialog accepts, so no gateway is made for this host.")), setup.skipped());
    }

    @Test void anIpv6HostGetsTheBracketsAUrlWritesItWithAndTheNameCreateGatewayGivesThatUrl() {
        var setup = MassSetupHosts.of(List.of(new Service("2001:DB8::1", 8443, true), new Service("[::1]", 80, false),
                new Service("not.ipv6:8080", 443, true)));

        assertEquals(List.of("2001:db8::1", "[::1]"), setup.hosts().stream().map(MassSetupHosts.Host::domain).toList(),
                "A mapping keeps the host as Burp writes it, which is what a request is looked up by");
        assertEquals(Target.parse("https://[2001:db8::1]:8443"), setup.hosts().get(0).target());
        assertEquals("https://[2001:db8::1]:8443", setup.hosts().get(0).target().url());
        assertEquals("aws_ip_rotator_[2001:db8::1]", AwsIpRotatorManager.gatewayName(setup.hosts().get(0).target().url()));
        assertEquals("http://[::1]", setup.hosts().get(1).target().url());
        assertEquals(List.of("not.ipv6:8080"), setup.skipped().stream().map(MassSetupHosts.Skipped::host).toList());
    }

    @Test void eachHostComesOnceInTheOrderFirstSeenAndTakesHttpsWhenAnyOfItsRequestsUsedIt() {
        var services = new java.util.ArrayList<Service>(List.of(new Service("a.example", 80, false), new Service("B.example", 443, true),
                new Service("A.Example", 8443, true), new Service("a.example", 80, false), new Service("bad host", 443, true),
                new Service("Bad Host", 80, false), new Service("", 443, true)));
        services.add(null);

        var setup = MassSetupHosts.of(services);

        assertEquals(List.of(new MassSetupHosts.Host("a.example", Target.parse("https://a.example:8443")),
                new MassSetupHosts.Host("b.example", Target.parse("https://b.example"))), setup.hosts());
        assertEquals(List.of(new MassSetupHosts.Skipped("bad host", "https://bad host is no HTTP(S) URL the Create Gateway "
                + "dialog accepts, so no gateway is made for this host.")), setup.skipped(),
                "A request with no service or no host names nothing to skip");
    }
}
