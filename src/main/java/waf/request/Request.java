package waf.request;

import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Immutable snapshot of the HTTP request fields inspected by the WAF. */
public record Request(
        String method,
        String rawTarget,
        String protocol,
        List<Map.Entry<String, String>> headers,
        List<Map.Entry<String, String>> cookies,
        List<Map.Entry<String, String>> args,
        String body) {

    public Request {
        headers = List.copyOf(headers);
        cookies = List.copyOf(cookies);
        args = List.copyOf(args);
    }

    public static Request from(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        String rawTarget = exchange.getRequestURI().toASCIIString();
        String protocol = exchange.getProtocol();

        List<Map.Entry<String, String>> headerEntries = new ArrayList<>();
        Headers requestHeaders = exchange.getRequestHeaders();
        requestHeaders.forEach((name, values) -> {
            for (String value : values) {
                headerEntries.add(entry(name, value));
            }
        });

        List<Map.Entry<String, String>> cookieEntries = parseCookies(requestHeaders);
        List<Map.Entry<String, String>> argEntries = new ArrayList<>();

        String rawQuery = exchange.getRequestURI().getRawQuery();
        if (rawQuery != null && !rawQuery.isEmpty()) {
            parseFormPairs(rawQuery, argEntries);
        }

        byte[] bodyBytes = exchange.getRequestBody().readAllBytes();
        // ISO-8859-1 is used as a byte-preserving container because Host forwards
        // request.body().getBytes(ISO_8859_1) to the backend.
        String body = new String(bodyBytes, StandardCharsets.ISO_8859_1);
        String contentType = firstHeader(requestHeaders, "Content-Type");
        String parseBody = new String(bodyBytes, StandardCharsets.UTF_8);

        if (contentType != null && contentType.toLowerCase().startsWith("application/x-www-form-urlencoded")) {
            parseFormPairs(parseBody, argEntries);
        } else if (contentType != null && isJson(contentType) && !parseBody.isBlank()) {
            try {
                JsonElement json = JsonParser.parseString(parseBody);
                flattenJson("", json, argEntries);
            } catch (RuntimeException ignored) {
                // Invalid JSON is left for the application to reject; the WAF does not invent fields.
            }
        }

        return new Request(method, rawTarget, protocol,
                headerEntries, cookieEntries, argEntries, body);
    }

    private static boolean isJson(String contentType) {
        String mime = contentType.split(";", 2)[0].trim().toLowerCase();
        return mime.equals("application/json") || mime.endsWith("+json");
    }

    private static String firstHeader(Headers headers, String name) {
        for (Map.Entry<String, List<String>> header : headers.entrySet()) {
            if (header.getKey().equalsIgnoreCase(name) && !header.getValue().isEmpty()) {
                return header.getValue().get(0);
            }
        }
        return null;
    }

    private static List<Map.Entry<String, String>> parseCookies(Headers headers) {
        List<Map.Entry<String, String>> result = new ArrayList<>();
        for (Map.Entry<String, List<String>> header : headers.entrySet()) {
            if (!header.getKey().equalsIgnoreCase("Cookie")) continue;
            for (String line : header.getValue()) {
                for (String rawCookie : line.split(";")) {
                    String cookie = rawCookie.trim();
                    if (cookie.isEmpty()) continue;
                    int equals = cookie.indexOf('=');
                    if (equals < 0) result.add(entry(cookie, ""));
                    else result.add(entry(cookie.substring(0, equals).trim(), cookie.substring(equals + 1).trim()));
                }
            }
        }
        return result;
    }

    private static void parseFormPairs(String encoded, List<Map.Entry<String, String>> target) {
        if (encoded == null || encoded.isEmpty()) return;
        for (String pair : encoded.split("&", -1)) {
            if (pair.isEmpty()) continue;
            int equals = pair.indexOf('=');
            String rawName = equals < 0 ? pair : pair.substring(0, equals);
            String rawValue = equals < 0 ? "" : pair.substring(equals + 1);
            target.add(entry(decode(rawName), decode(rawValue)));
        }
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return value;
        }
    }

    private static void flattenJson(String path, JsonElement element, List<Map.Entry<String, String>> target) {
        if (element == null || element.isJsonNull()) return;
        if (element.isJsonObject()) {
            for (Map.Entry<String, JsonElement> property : element.getAsJsonObject().entrySet()) {
                String child = path.isEmpty() ? property.getKey() : path + "." + property.getKey();
                // ARGS_NAMES are derived from the keys of these entries in Engine.
                flattenJson(child, property.getValue(), target);
            }
        } else if (element.isJsonArray()) {
            for (JsonElement item : element.getAsJsonArray()) flattenJson(path, item, target);
        } else {
            target.add(entry(path, element.getAsString()));
        }
    }

    private static Map.Entry<String, String> entry(String name, String value) {
        return new AbstractMap.SimpleImmutableEntry<>(name, value == null ? "" : value);
    }
}
