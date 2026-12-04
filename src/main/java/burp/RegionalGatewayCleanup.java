package burp;

import software.amazon.awssdk.identity.spi.AwsCredentialsIdentity;
import software.amazon.awssdk.identity.spi.IdentityProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.NotFoundException;
import software.amazon.awssdk.services.apigateway.model.TooManyRequestsException;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BooleanSupplier;

final class RegionalGatewayCleanup implements GatewayCleanup.Backend {
    // AWS allows about one REST API deletion every 30 seconds per account and region; wait out the throttle.
    private static final long[] THROTTLE_WAITS_MS = {5_000, 10_000, 20_000, 30_000, 30_000, 30_000, 30_000, 30_000};
    private final Region home;
    private final IdentityProvider<? extends AwsCredentialsIdentity> credentials;

    RegionalGatewayCleanup(Region home, IdentityProvider<? extends AwsCredentialsIdentity> credentials) {
        this.home = home;
        this.credentials = credentials;
    }

    private Optional<Region> region(String id) {
        return ApiGatewayClient.serviceMetadata().regions().stream()
                .filter(r -> r != null && r.id().equals(id) && Region.regions().contains(r) && !r.isGlobalRegion()
                        && r.metadata() != null && r.metadata().partition().id().equals(home.metadata().partition().id()))
                .findFirst();
    }

    public boolean supports(String region) { return region(region).isPresent(); }

    private ApiGatewayClient client(String region) {
        Region target = region(region).orElseThrow(() -> new IllegalArgumentException("Unsupported region"));
        return ApiGatewayClient.builder().region(target).credentialsProvider(credentials)
                .endpointOverride(java.net.URI.create("https://" + ApiGatewayClient.serviceMetadata().endpointFor(target))).build();
    }

    public GatewayCleanup.Shape inspect(String region, String id) {
        try (ApiGatewayClient client = client(region)) {
            return GatewayInventory.rotatorBackend(client, id) != null ? GatewayCleanup.Shape.ROTATOR : GatewayCleanup.Shape.OTHER;
        } catch (NotFoundException e) {
            return GatewayCleanup.Shape.MISSING;
        }
    }

    public boolean delete(String region, String id, BooleanSupplier keepTrying) throws InterruptedException {
        try (ApiGatewayClient client = client(region)) {
            for (int attempt = 0; ; attempt++) {
                try {
                    client.deleteRestApi(b -> b.restApiId(id));
                    return true;
                } catch (NotFoundException e) {
                    return false;
                } catch (TooManyRequestsException e) {
                    if (attempt >= THROTTLE_WAITS_MS.length || !keepTrying.getAsBoolean()) throw e;
                    Thread.sleep(THROTTLE_WAITS_MS[attempt] + ThreadLocalRandom.current().nextLong(2_000));
                    if (!keepTrying.getAsBoolean()) throw e;
                }
            }
        }
    }
}
