package waf.request;

import com.sun.net.httpserver.HttpExchange;
import java.io.IOException;
import java.util.List;
import java.util.Map;

public record Request(
        String method,
        String rawTarget,
        String protocol,
        List<Map.Entry<String, String>> headers,
        List<Map.Entry<String, String>> cookies,
        List<Map.Entry<String, String>> args,
        String body) {

    public static Request from(HttpExchange exchange) throws IOException {
        return null;
    }
}
