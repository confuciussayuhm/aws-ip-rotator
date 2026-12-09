package burp;

/**
 * What became of the AWS connection a gateway job ran through, by the time its result reaches the UI thread:
 * {@link AwsSession#check} answers it. The AWS Gateways table lists the gateways of the extension's connection, so only
 * a job whose connection is still current adds rows to it. Refresh List, Create Gateway and mass gateway setup decide
 * here what their results may still change.
 */
enum JobConnection {
    /** The job's connection is still the extension's. */
    CURRENT,
    /**
     * Test Connection to AWS replaced the job's connection, whether the test connected or not: the AWS Gateways table
     * lists another connection's gateways now.
     */
    REPLACED,
    /** The extension unloaded: the job changes and shows nothing. */
    UNLOADED;

    /** Whether the job's gateways may join the AWS Gateways table: only while its connection is current. */
    boolean fillsTable() {
        return this == CURRENT;
    }

    /** Whether the job may still change anything or show its result: not once the extension unloaded. */
    boolean reports() {
        return this != UNLOADED;
    }
}
