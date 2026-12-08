package burp;

import burp.api.montoya.persistence.PersistedObject;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** An in-memory stand-in for a Burp project's extension data: strings, booleans, integers and child objects. */
final class ProjectData {
    private ProjectData() {}

    static PersistedObject object() {
        // One map per value type, as Burp keeps a string and a boolean under the same key apart.
        Map<String, Map<String, Object>> values = new HashMap<>();
        return (PersistedObject) Proxy.newProxyInstance(PersistedObject.class.getClassLoader(), new Class[]{PersistedObject.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    if (name.equals("childObjectKeys")) return Map.copyOf(of(values, "ChildObject")).keySet();
                    if (name.equals("deleteChildObject")) { of(values, "ChildObject").remove((String) args[0]); return null; }
                    if (name.startsWith("get")) return of(values, name.substring(3)).get((String) args[0]);
                    if (name.startsWith("set")) { of(values, name.substring(3)).put((String) args[0], args[1]); return null; }
                    throw new AssertionError(method);
                });
    }

    private static Map<String, Object> of(Map<String, Map<String, Object>> values, String type) {
        return values.computeIfAbsent(type, t -> new LinkedHashMap<>());
    }
}
