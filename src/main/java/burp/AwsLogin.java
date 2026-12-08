package burp;

/**
 * What the AWS Configuration tab connects to AWS with: an authentication method, what that method needs, and a
 * region. Fields the method does not use are null.
 */
record AwsLogin(Method method, String profile, String accessKey, String secretKey, String region) {
    /** The authentication methods, in the order the AWS Configuration tab lists them. */
    enum Method {
        DEFAULT_CREDENTIALS("Default Credentials", "Default Credentials (Environment/Config)"),
        PROFILE("AWS Profile", "AWS Profile"),
        ACCESS_KEY("Access Key & Secret", "Access Key & Secret");

        /** As the extension output names it. */
        final String label;
        private final String option;

        Method(String label, String option) {
            this.label = label;
            this.option = option;
        }

        /** As the AWS Configuration tab's method list shows it. */
        @Override
        public String toString() {
            return option;
        }
    }

    static AwsLogin defaultCredentials(String region) {
        return new AwsLogin(Method.DEFAULT_CREDENTIALS, null, null, null, region);
    }

    static AwsLogin profile(String profile, String region) {
        return new AwsLogin(Method.PROFILE, profile, null, null, region);
    }

    static AwsLogin accessKey(String accessKey, String secretKey, String region) {
        return new AwsLogin(Method.ACCESS_KEY, null, accessKey, secretKey, region);
    }
}
