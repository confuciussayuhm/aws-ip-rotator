package burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** The one reading of a target URL that the UI, MCP creation, the listings by target and the gateway name share. */
class TargetTest {
    @Test void gatewayForAHostWithAnUnderscoreIsNamedAsTheUiNamesIt() {
        assertEquals("aws_ip_rotator_my_host_example_com", Target.parse("https://my_host.example.com/base").gatewayName());
        assertEquals("aws_ip_rotator_my_host_example_com", AwsIpRotatorManager.gatewayName("https://My_Host.example.com:8443/base/"));
    }
}
