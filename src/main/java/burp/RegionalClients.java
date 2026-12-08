package burp;

import software.amazon.awssdk.identity.spi.AwsCredentialsIdentity;
import software.amazon.awssdk.identity.spi.IdentityProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.regions.ServiceMetadata;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigatewayv2.ApiGatewayV2Client;
import java.net.URI;

/**
 * API Gateway clients for any region, made with one connection's credentials. Each client reaches the endpoint the
 * SDK's region metadata names for its region, pinned so that environmental service-endpoint overrides cannot redirect
 * these credentialed calls. Closing the connection's own client leaves these working; the caller closes each one.
 */
final class RegionalClients {
    private final IdentityProvider<? extends AwsCredentialsIdentity> credentials;

    RegionalClients(IdentityProvider<? extends AwsCredentialsIdentity> credentials) {
        this.credentials = credentials;
    }

    /** A REST API (v1) client for region. */
    ApiGatewayClient rest(Region region) {
        return ApiGatewayClient.builder().region(region).credentialsProvider(credentials)
                .endpointOverride(endpoint(ApiGatewayClient.serviceMetadata(), region)).build();
    }

    /** An HTTP and WebSocket API (v2) client for region. */
    ApiGatewayV2Client v2(Region region) {
        return ApiGatewayV2Client.builder().region(region).credentialsProvider(credentials)
                .endpointOverride(endpoint(ApiGatewayV2Client.serviceMetadata(), region)).build();
    }

    // SDK region metadata gives an AWS hostname, not a URL.
    private static URI endpoint(ServiceMetadata service, Region region) {
        return URI.create("https://" + service.endpointFor(region));
    }
}
