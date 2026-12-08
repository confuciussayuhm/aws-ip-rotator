package burp;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import java.net.URI;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Every regional client a connection makes, for inventory, cleanup and Update Gateway alike, carries the connection's
 * credentials to the AWS endpoint of the region it was made for.
 */
class RegionalClientsTest {
    private final StaticCredentialsProvider credentials =
            StaticCredentialsProvider.create(AwsBasicCredentials.create("AKIAEXAMPLE", "secret"));
    private final RegionalClients clients = new RegionalClients(credentials);

    @Test void aRestClientReachesTheRegionsOwnApiGatewayEndpointWithTheConnectionsCredentials() {
        try (var rest = clients.rest(Region.AP_SOUTHEAST_2)) {
            var config = rest.serviceClientConfiguration();
            assertEquals(Region.AP_SOUTHEAST_2, config.region());
            assertEquals(Optional.of(URI.create("https://apigateway.ap-southeast-2.amazonaws.com")), config.endpointOverride());
            assertSame(credentials, config.credentialsProvider());
        }
    }

    @Test void aV2ClientReachesTheRegionsOwnApiGatewayEndpointWithTheConnectionsCredentials() {
        try (var v2 = clients.v2(Region.EU_WEST_1)) {
            var config = v2.serviceClientConfiguration();
            assertEquals(Region.EU_WEST_1, config.region());
            assertEquals(Optional.of(URI.create("https://apigateway.eu-west-1.amazonaws.com")), config.endpointOverride());
            assertSame(credentials, config.credentialsProvider());
        }
    }
}
