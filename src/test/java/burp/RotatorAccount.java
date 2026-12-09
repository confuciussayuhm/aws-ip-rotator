package burp;

import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.fail;

/**
 * An AWS account of rotator-shaped REST APIs (a /{proxy+} resource with an HTTP_PROXY integration), for inventory and
 * creation tests. Per region, the APIs AWS lists, in the order they were added and a page of the requested size at a
 * time; per API, its backend and its stages. A region's listings or creations can be held, so a creation job stays
 * CHECKING or CREATING there until the test releases it.
 */
final class RotatorAccount {
    private final Map<String, List<RestApi>> apis = new ConcurrentHashMap<>();
    private final Map<String, String> backends = new ConcurrentHashMap<>();
    private final Map<String, List<String>> stages = new ConcurrentHashMap<>();
    private final Set<String> unlistable = ConcurrentHashMap.newKeySet();
    private final Map<String, Hold> listingHolds = new ConcurrentHashMap<>();
    private final Map<String, Hold> creationHolds = new ConcurrentHashMap<>();
    /** The API IDs whose backend was read. */
    final Set<String> inspected = ConcurrentHashMap.newKeySet();
    /** The API IDs whose stages were read, in order. */
    final List<String> stageReads = Collections.synchronizedList(new ArrayList<>());

    /** Lists api in region after the APIs already there, proxying to backend, with these stages (none: undeployed). */
    void add(String region, RestApi api, String backend, String... stageNames) {
        apis.computeIfAbsent(region, r -> Collections.synchronizedList(new ArrayList<>())).add(api);
        backends.put(api.id(), backend);
        stages.put(api.id(), List.of(stageNames));
    }

    /** Reading the API's stages fails from now on, as when AWS throttles it. */
    void failStageReads(String apiId) {
        stages.remove(apiId);
    }

    /** Listing the region's APIs fails from now on, as when AWS throttles it. */
    void failListings(String region) {
        unlistable.add(region);
    }

    /** Listing the region's APIs waits from now on until the hold is released, so a creation there stays CHECKING. */
    Hold holdListings(String region) {
        return listingHolds.computeIfAbsent(region, r -> new Hold());
    }

    /** Creating a gateway in the region waits from now on until the hold is released, so a creation there stays CREATING. */
    Hold holdCreations(String region) {
        return creationHolds.computeIfAbsent(region, r -> new Hold());
    }

    /** Creates a gateway as creator does, once the region's creations are not held. */
    GatewayCreation.Creator creator(GatewayCreation.Creator creator) {
        return (target, region, stageName) -> {
            Hold hold = creationHolds.get(region);
            if (hold != null) hold.pass();
            return creator.create(target, region, stageName);
        };
    }

    /** A step held in one region: each call that reaches it waits there until the hold is released. */
    static final class Hold {
        private final CountDownLatch reached = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);

        /** Whether a call reached the held step within ten seconds. */
        boolean awaitReached() throws InterruptedException {
            return reached.await(10, TimeUnit.SECONDS);
        }

        /** Lets the calls waiting at the step, and every later one, go on. */
        void release() {
            released.countDown();
        }

        private void pass() {
            reached.countDown();
            try {
                if (!released.await(30, TimeUnit.SECONDS)) throw new IllegalStateException("The hold was never released.");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
        }
    }

    /** An inventory of this account; it never reads V2 APIs. */
    GatewayInventory inventory() {
        return inventory((api, targetUrl) -> {});
    }

    /** An inventory of this account that tells reads each target it reads. */
    GatewayInventory inventory(GatewayInventory.TargetReads reads) {
        return new GatewayInventory(Region.US_EAST_1, r -> new Client(r.id()), r -> fail("V2 is never read"), reads);
    }

    private final class Client implements ApiGatewayClient {
        private final String region;
        Client(String region) { this.region = region; }
        public GetRestApisResponse getRestApis(GetRestApisRequest req) {
            Hold hold = listingHolds.get(region);
            if (hold != null) hold.pass();
            if (unlistable.contains(region)) throw TooManyRequestsException.builder().statusCode(429).message("Too Many Requests").build();
            List<RestApi> all = List.copyOf(apis.getOrDefault(region, List.of()));
            int at = req.position() == null ? 0 : Integer.parseInt(req.position());
            int end = Math.min(at + req.limit(), all.size());
            var page = GetRestApisResponse.builder().items(all.subList(Math.min(at, all.size()), end));
            return (end < all.size() ? page.position(String.valueOf(end)) : page).build();
        }
        public GetResourcesResponse getResources(GetResourcesRequest req) {
            inspected.add(req.restApiId());
            return GetResourcesResponse.builder().items(Resource.builder().id("root").path("/").build(),
                    Resource.builder().id("proxy-id").path("/{proxy+}").build()).build();
        }
        public GetIntegrationResponse getIntegration(GetIntegrationRequest req) {
            return GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).uri(backends.get(req.restApiId())).build();
        }
        public GetStagesResponse getStages(GetStagesRequest req) {
            stageReads.add(req.restApiId());
            var names = stages.get(req.restApiId());
            if (names == null) throw TooManyRequestsException.builder().statusCode(429).message("Too Many Requests").build();
            return GetStagesResponse.builder().item(names.stream().map(s -> Stage.builder().stageName(s).build()).toList()).build();
        }
        public String serviceName() { return "test"; }
        public void close() { }
    }
}
