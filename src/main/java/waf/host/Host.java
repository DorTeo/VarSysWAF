package waf.host;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import waf.engine.Engine;
import waf.engine.Verdict;
import waf.request.Request;
import waf.seclang.LoadResult;
import waf.seclang.Rule;
import waf.seclang.SecLangLoader;
import waf.seclang.Skipped;

public final class Host {

    private static final int PORT = 5081;
    private static final Path RULE_FILE = Path.of("rules/crs-subset.conf");
    private static final int THRESHOLD = 5;

    private static final Gson GSON = new Gson();

    private static final HttpClient API_CLIENT = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .build();

    private static final Set<String> HEADERS_NOT_FORWARDED = Set.of(
            "connection",
            "keep-alive",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "host",
            "content-length",
            "expect",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto");

    private static final List<Map<String, Object>> DEMO_RIDES = List.of(
            Map.of("id", 1, "customer", "Ana", "from", "Center", "to", "Airport"),
            Map.of("id", 2, "customer", "O'Brien", "from", "Station", "to", "Hospital"));

    public static void main(String[] args) throws IOException {
        String bindAddress = System.getenv().getOrDefault("WAF_BIND_ADDRESS", "127.0.0.1");
        String apiUrl = System.getenv("API_URL");

        LoadResult rules = SecLangLoader.load(RULE_FILE);
        printReport(rules);
        Engine engine = new Engine(rules.loaded(), THRESHOLD);

        HttpServer server = HttpServer.create(new InetSocketAddress(bindAddress, PORT), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        server.createContext("/waf/rules", ex -> respond(ex, 200, Map.of(
                "loaded", rules.loaded().stream().map(Rule::id).toList(),
                "skipped", rules.skipped())));
        server.createContext("/", ex -> filter(ex, engine, apiUrl));

        server.start();

        System.out.println("Listening on http://" + bindAddress + ":" + PORT + "/");
        System.out.println(apiUrl == null
                ? "Answering as the demo API"
                : "Forwarding passed requests to " + apiUrl);
    }

    private static void printReport(LoadResult rules) {
        System.out.println("Loaded " + rules.loaded().size() + " rules:");
        for (Rule rule : rules.loaded()) {
            String transforms = String.join(",", rule.transforms());
            System.out.println("  " + rule.id() + "  " + rule.operator() + "  t:" + transforms + "  " + rule.msg());
        }

        System.out.println("Skipped " + rules.skipped().size() + " rules:");
        for (Skipped skipped : rules.skipped()) {
            System.out.println("  " + skipped.id() + "  " + skipped.reason());
        }
    }

    private static void filter(HttpExchange ex, Engine engine, String apiUrl) throws IOException {
        Request request;
        Verdict verdict;
        long micros;

        try {
            request = Request.from(ex);

            long start = System.nanoTime();
            verdict = engine.evaluate(request);
            micros = (System.nanoTime() - start) / 1_000;
        } catch (RuntimeException e) {
            e.printStackTrace();
            respond(ex, 500, Map.of("error", String.valueOf(e)));
            return;
        }

        List<String> ids = verdict.ruleIds();

        ex.getResponseHeaders().set("X-Waf-Score", String.valueOf(verdict.score()));
        ex.getResponseHeaders().set("X-Waf-Rules", String.join(",", ids));
        ex.getResponseHeaders().set("X-Waf-Micros", String.valueOf(micros));

        System.out.printf("%s %s score=%d rules=%s %dus%n",
                ex.getRequestMethod(), ex.getRequestURI().getRawPath(), verdict.score(), ids, micros);

        if (verdict.blocked()) {
            respond(ex, 403, Map.of("blocked", true, "score", verdict.score(), "rules", ids));
        } else if (apiUrl != null) {
            forwardToApi(ex, request, apiUrl);
        } else {
            answerAsDemoApi(ex);
        }
    }

    private static void forwardToApi(HttpExchange ex, Request request, String apiUrl) throws IOException {
        HttpResponse<byte[]> answer;

        try {
            answer = API_CLIENT.send(requestToApi(ex, request, apiUrl), HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException | InterruptedException | IllegalArgumentException e) {
            respond(ex, 502, Map.of("error", String.valueOf(e)));
            return;
        }

        answer.headers().map().forEach((name, values) -> {
            if (!HEADERS_NOT_FORWARDED.contains(name.toLowerCase())) {
                ex.getResponseHeaders().put(name, values);
            }
        });

        send(ex, answer.statusCode(), answer.body());
    }

    private static HttpRequest requestToApi(HttpExchange ex, Request request, String apiUrl) {
        URI samePathOnApi = URI.create(apiUrl + request.rawTarget());

        byte[] body = request.body().getBytes(StandardCharsets.ISO_8859_1);
        HttpRequest.BodyPublisher bodyToSend = body.length == 0
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(body);

        HttpRequest.Builder toApi = HttpRequest.newBuilder(samePathOnApi).method(request.method(), bodyToSend);

        ex.getRequestHeaders().forEach((name, values) -> {
            if (!HEADERS_NOT_FORWARDED.contains(name.toLowerCase())) {
                values.forEach(value -> toApi.header(name, value));
            }
        });
        toApi.header("X-Forwarded-For", ex.getRemoteAddress().getAddress().getHostAddress());

        String hostTheClientCalled = ex.getRequestHeaders().getFirst("Host");
        if (hostTheClientCalled != null) {
            toApi.header("X-Forwarded-Host", hostTheClientCalled);
        }

        return toApi.build();
    }

    private static void answerAsDemoApi(HttpExchange ex) throws IOException {
        if (ex.getRequestURI().getRawPath().equals("/api/rides")) {
            respond(ex, 200, DEMO_RIDES);
        } else {
            respond(ex, 404, Map.of("error", "not found"));
        }
    }

    private static void respond(HttpExchange ex, int status, Object body) throws IOException {
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        send(ex, status, GSON.toJson(body).getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange ex, int status, byte[] body) throws IOException {
        ex.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);

        try (OutputStream out = ex.getResponseBody()) {
            out.write(body);
        }

        ex.close();
    }
}
