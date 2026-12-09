package burp;

import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The end of mass gateway setup (Send to AWS IP Rotator > Create Gateways): the gateways it created join their hosts'
 * domain mappings and, while the connection it created them through is the extension's, the AWS Gateways table; then
 * its summary shows.
 */
class MassSetupEndTest {
    private static final MassSetupHosts.Host API = new MassSetupHosts.Host("api.example.com", Target.parse("https://api.example.com"));
    private static final MassSetupHosts.Host WWW = new MassSetupHosts.Host("www.example.com", Target.parse("https://www.example.com"));
    private static final AwsIpRotatorManager.AwsIpRotatorGateway EAST = gateway("abc123defg", "us-east-1", "https://api.example.com");
    private static final AwsIpRotatorManager.AwsIpRotatorGateway WEST = gateway("xyz789hijk", "eu-west-1", "https://api.example.com");
    /** The note Create Gateway ends with too, for the same reason. */
    private static final String TWO_LEFT_OUT = "2 gateway(s) were not added to the AWS Gateways table: Test Connection to "
            + "AWS replaced the connection they were created through. Refresh List shows them once a connection reaches "
            + "that account again.";

    private final MappingStore mappings = new MappingStore();
    /** What the end showed and changed outside the mapping store, in order. */
    private final List<String> shown = new ArrayList<>();
    private final MassSetupEnd.Ui ui = new MassSetupEnd.Ui() {
        @Override public void row(AwsIpRotatorManager.AwsIpRotatorGateway gateway) { shown.add("row " + gateway.apiId); }
        @Override public void mapping(DomainConfig mapping) { shown.add("mapping " + mapping.getDomain()); }
        @Override public void saveMappings() { shown.add("save"); }
        @Override public void summary(String title, String text, boolean warning) {
            shown.add("summary " + title + (warning ? " (warning)" : ""));
            summaries.add(text);
        }
        @Override public void output(String line) { shown.add("output " + line); }
        @Override public void error(String line) { shown.add("error " + line); }
    };
    private final List<String> summaries = new ArrayList<>();

    private MassSetupEnd end(List<MassSetupHosts.Skipped> skipped) {
        return new MassSetupEnd(List.of(API, WWW), skipped, mappings, ui);
    }

    private static Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> created() {
        Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> created = new LinkedHashMap<>();
        created.put("api.example.com", List.of(EAST, WEST));
        created.put("www.example.com", List.of());
        return created;
    }

    private static Map<String, List<String>> failed() {
        Map<String, List<String>> failed = new LinkedHashMap<>();
        failed.put("api.example.com", List.of());
        failed.put("www.example.com", List.of("ap-south-1: Rate exceeded"));
        return failed;
    }

    @Test void onTheConnectionItStartedWithTheSetupAddsItsGatewaysToTheirMappingsAndTheTableThenSumsUp() {
        end(List.of()).finish(created(), failed(), false, JobConnection.CURRENT);

        assertEquals(List.of("https://abc123defg.execute-api.us-east-1.amazonaws.com/v1",
                "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1"), urls("api.example.com"));
        assertNull(mappings.find("www.example.com"), "A host that got no gateway gets no mapping");
        assertEquals(List.of("row abc123defg", "row xyz789hijk", "mapping api.example.com", "save",
                "summary Mass Setup Complete (with errors) (warning)",
                "output Mass gateway setup complete: 2 created, 1 failed"), shown);
        assertEquals("Mass Setup Complete:\n\n"
                + "+ api.example.com: 2 gateway(s) (us-east-1, eu-west-1)\n"
                + "x www.example.com: Failed in ap-south-1: Rate exceeded\n"
                + "\nTotal: 2 gateway(s) created across 1 domain(s), 1 failed", summaries.get(0));
    }

    @Test void afterTestConnectionReplacedItsConnectionTheSetupStillMapsItsGatewaysButLeavesThemOutOfTheTableAndSaysHowMany() {
        end(List.of()).finish(created(), failed(), false, JobConnection.REPLACED);

        assertEquals(List.of("https://abc123defg.execute-api.us-east-1.amazonaws.com/v1",
                "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1"), urls("api.example.com"));
        assertEquals(List.of("mapping api.example.com", "save", "summary Mass Setup Complete (with errors) (warning)",
                "output Mass gateway setup complete: 2 created, 1 failed. " + TWO_LEFT_OUT), shown);
        assertEquals("Mass Setup Complete:\n\n"
                + "+ api.example.com: 2 gateway(s) (us-east-1, eu-west-1)\n"
                + "x www.example.com: Failed in ap-south-1: Rate exceeded\n"
                + "\nTotal: 2 gateway(s) created across 1 domain(s), 1 failed\n\n" + TWO_LEFT_OUT, summaries.get(0));
    }

    @Test void afterTheExtensionUnloadedTheSetupAddsNoRowChangesNoMappingAndShowsNothing() {
        mappings.addGateway("api.example.com", new GatewayConfig("https://lmn456opqr.execute-api.ap-south-1.amazonaws.com/v1",
                "ap-south-1"));

        end(List.of(new MassSetupHosts.Skipped("exa mple.com", "no URL"))).finish(created(), failed(), true,
                JobConnection.UNLOADED);

        assertEquals(List.of("https://lmn456opqr.execute-api.ap-south-1.amazonaws.com/v1"), urls("api.example.com"));
        assertNull(mappings.find("www.example.com"));
        assertEquals(List.of(), shown, "No row, no mapping shown or saved, no summary and no log line");
    }

    @Test void aGatewayTheMappingRefusesASkippedHostAndACancelAreNamedAfterTheTotal() {
        var refused = new AwsIpRotatorManager.AwsIpRotatorGateway("abc123defg", "aws_ip_rotator_api_example_com",
                Instant.parse("2026-12-08T10:00:00Z"), "https://api.example.com", "ftp://abc123defg.example/v1/", "us-east-1");
        Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> created = new LinkedHashMap<>();
        created.put("api.example.com", List.of(refused, WEST));

        end(List.of(new MassSetupHosts.Skipped("exa mple.com", "no URL"))).finish(created, Map.of(), true, JobConnection.CURRENT);

        assertEquals(List.of("https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1"), urls("api.example.com"));
        String summary = summaries.get(0);
        assertTrue(summary.startsWith("Mass Setup Complete:\n\n+ api.example.com: 2 gateway(s) (us-east-1, eu-west-1)\n"
                + "\nTotal: 2 gateway(s) created across 1 domain(s)\n\nCreated but not added to a domain mapping:\n"
                + "- api.example.com: The gateway URL ftp://abc123defg.example/v1 "), summary);
        assertTrue(summary.endsWith("\n\nSkipped, no gateway made:\n- exa mple.com: no URL\n\n(Operation was cancelled)"), summary);
        assertTrue(shown.get(0).startsWith("error Mass setup left a gateway out of mapping api.example.com: The gateway URL"),
                shown.get(0));
        assertTrue(shown.contains("summary Mass Setup Complete (with errors) (warning)"), shown.toString());
        assertTrue(shown.containsAll(List.of("row abc123defg", "row xyz789hijk")), shown.toString());
    }

    @Test void aReplacedConnectionThatCreatedNothingHasNoGatewaysToExplain() {
        Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> none = new LinkedHashMap<>();
        none.put("api.example.com", List.of());

        end(List.of()).finish(none, failed(), false, JobConnection.REPLACED);

        assertFalse(summaries.get(0).contains("not added to the AWS Gateways table"), summaries.get(0));
        assertEquals("output Mass gateway setup complete: 0 created, 1 failed", shown.get(shown.size() - 1));
    }

    private List<String> urls(String host) {
        return mappings.find(host).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }

    private static AwsIpRotatorManager.AwsIpRotatorGateway gateway(String id, String region, String target) {
        return new AwsIpRotatorManager.AwsIpRotatorGateway(id, "aws_ip_rotator_api_example_com",
                Instant.parse("2026-12-08T10:00:00Z"), target,
                "https://" + id + ".execute-api." + region + ".amazonaws.com/v1/", region);
    }
}
