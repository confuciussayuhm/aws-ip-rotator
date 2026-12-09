package burp;

/**
 * What became of the AWS connection a gateway job ran through, by the time its result reaches the UI thread:
 * {@link AwsSession#jobConnection} answers it. The AWS Gateways table lists the gateways of the extension's connection, so only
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

    /**
     * What Create Gateway and mass gateway setup end with, in their summary and output log line, when they created
     * gateways through a connection Test Connection to AWS replaced, so left them out of the AWS Gateways table; null
     * when they left none out: the job's connection {@link #fillsTable fills the table}, or it created nothing.
     */
    String leftOutOfTable(int created) {
        if (fillsTable() || created == 0) return null;
        return created + " gateway(s) were not added to the AWS Gateways table: Test Connection to AWS replaced the "
                + "connection they were created through. Refresh List shows them once a connection reaches that account "
                + "again.";
    }

    /** Whether the job may still change anything or show its result: not once the extension unloaded. */
    boolean mayReport() {
        return this != UNLOADED;
    }
}
