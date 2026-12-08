package burp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * Delete Gateway in the AWS Gateways table: deletes the selected gateways in AWS, several at once, and takes each one
 * AWS accepted out of the domain mappings through the same removal step as the MCP deletion.
 */
final class GatewayTableDeletion {
    private static final int MAX_PARALLEL = 8;

    /** A selected row of the AWS Gateways table: its REST API and that API's name. */
    record Gateway(GatewayCleanup.Resource api, String name) {}

    interface Aws {
        /** Returns once AWS accepted the deletion; throws AWS's error when it refused. */
        void delete(GatewayCleanup.Resource api) throws Exception;
    }

    private final Aws aws;
    private final Consumer<GatewayCleanup.Resource> unmap;
    private final Consumer<GatewayCleanup.Resource> deleted;

    /**
     * unmap is the removal step that takes a deleted REST API out of the mappings, saves and shows them. deleted is told
     * of each gateway AWS deleted, before unmap runs for it.
     */
    GatewayTableDeletion(Aws aws, Consumer<GatewayCleanup.Resource> unmap, Consumer<GatewayCleanup.Resource> deleted) {
        this.aws = aws;
        this.unmap = unmap;
        this.deleted = deleted;
    }

    /** Deletes every gateway and returns one line per gateway that failed, naming it and the cause. */
    List<String> delete(List<Gateway> gateways) {
        List<String> failures = Collections.synchronizedList(new ArrayList<>());
        if (gateways.isEmpty()) return failures;
        ExecutorService executor = Executors.newFixedThreadPool(Math.min(gateways.size(), MAX_PARALLEL));
        try {
            List<CompletableFuture<Void>> futures = new ArrayList<>();
            for (Gateway g : gateways) futures.add(CompletableFuture.runAsync(() -> deleteOne(g, failures), executor));
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
        } finally {
            executor.shutdown();
        }
        return failures;
    }

    private void deleteOne(Gateway g, List<String> failures) {
        var api = g.api();
        String label = g.name() + " (" + api.id() + ") - " + api.region() + ": ";
        try {
            aws.delete(api);
        } catch (Exception e) {
            failures.add(label + e.getMessage());
            return;
        }
        deleted.accept(api);
        try {
            unmap.accept(api);
        } catch (RuntimeException e) {
            failures.add(label + "deleted in AWS, but the domain mappings could not be updated (" + e.getMessage()
                    + "); remove it from them by hand");
        }
    }
}
