package waf.engine;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import waf.request.Request;
import waf.seclang.Rule;

/** Executes the supported CRS SecRule subset and applies anomaly scoring. */
public final class Engine {

    private static final Map<String, Pattern> REGEX_CACHE = new ConcurrentHashMap<>();
    private final List<Rule> rules;
    private final int threshold;

    public Engine(List<Rule> rules, int threshold) {
        this.rules = List.copyOf(rules);
        this.threshold = threshold;
    }

    public Verdict evaluate(Request request) {
        int score = 0;
        boolean hasDisruptiveRule = false;
        List<String> matchedRuleIds = new ArrayList<>();

        for (Rule rule : rules) {
            if (!matchesRule(rule, request)) continue;

            matchedRuleIds.add(rule.id());
            score += rule.score();
            if (rule.block()) hasDisruptiveRule = true;
        }

        boolean blocked = hasDisruptiveRule && score >= threshold;
        return new Verdict(score, blocked, List.copyOf(matchedRuleIds));
    }

    private boolean matchesRule(Rule rule, Request request) {
        List<Map.Entry<String, String>> candidates = new ArrayList<>();
        List<String> exclusions = new ArrayList<>();

        for (String expression : rule.targets()) {
            boolean excluded = expression.startsWith("!");
            String target = excluded ? expression.substring(1) : expression;
            if (excluded) {
                exclusions.add(target);
            } else {
                candidates.addAll(valuesFor(target, request));
            }
        }

        if (!exclusions.isEmpty()) {
            candidates.removeIf(candidate -> exclusions.stream()
                    .anyMatch(exclusion -> matchesExcludedTarget(exclusion, candidate)));
        }

        for (Map.Entry<String, String> candidate : candidates) {
            String value = applyTransforms(candidate.getValue(), rule.transforms());
            if (operatorMatches(rule.operator(), value, rule.pattern())) return true;
        }
        return false;
    }

    private static boolean matchesExcludedTarget(String exclusion, Map.Entry<String, String> candidate) {
        if (exclusion.startsWith("REQUEST_HEADERS:")) {
            String header = exclusion.substring("REQUEST_HEADERS:".length());
            return candidate.getKey().equalsIgnoreCase(header)
                    || candidate.getKey().equalsIgnoreCase("REQUEST_HEADERS:" + header);
        }
        return candidate.getKey().equalsIgnoreCase(exclusion);
    }

    private static List<Map.Entry<String, String>> valuesFor(String target, Request request) {
        List<Map.Entry<String, String>> values = new ArrayList<>();
        String upper = target.toUpperCase(Locale.ROOT);

        switch (upper) {
            case "REQUEST_URI", "REQUEST_URI_RAW" -> values.add(Map.entry(target, request.rawTarget()));
            // ModSecurity's REQUEST_FILENAME is the path component, URL-decoded.
            // Keep REQUEST_URI_RAW untouched, but inspect encoded path payloads here.
            case "REQUEST_FILENAME" -> values.add(Map.entry(target, decodePath(rawPath(request.rawTarget()))));
            case "REQUEST_LINE" -> values.add(Map.entry(target,
                    request.method() + " " + request.rawTarget() + " " + request.protocol()));
            case "REQUEST_HEADERS" -> values.addAll(request.headers());
            case "REQUEST_COOKIES" -> values.addAll(request.cookies());
            case "REQUEST_COOKIES_NAMES" -> request.cookies().forEach(cookie ->
                    values.add(Map.entry(cookie.getKey(), cookie.getKey())));
            case "ARGS" -> values.addAll(request.args());
            case "ARGS_NAMES" -> request.args().forEach(arg ->
                    values.add(Map.entry(arg.getKey(), arg.getKey())));
            case "FILES", "XML" -> {
                // Multipart file and XML parser support are intentionally outside this subset.
            }
            default -> {
                if (upper.startsWith("REQUEST_HEADERS:")) {
                    String wanted = target.substring("REQUEST_HEADERS:".length());
                    request.headers().stream()
                            .filter(header -> header.getKey().equalsIgnoreCase(wanted))
                            .forEach(values::add);
                } else if (upper.startsWith("XML:")) {
                    // XML selectors are accepted by the loader but currently produce no values.
                }
            }
        }
        return values;
    }

    private static String rawPath(String rawTarget) {
        int query = rawTarget.indexOf('?');
        return query >= 0 ? rawTarget.substring(0, query) : rawTarget;
    }

    /** Percent-decodes a URI path without treating '+' as a space. */
    private static String decodePath(String rawPath) {
        try {
            return java.net.URI.create(rawPath).getPath();
        } catch (IllegalArgumentException ex) {
            // The HTTP server normally rejects malformed request-targets before
            // this point. Preserve the raw path if a non-standard value remains.
            return rawPath;
        }
    }

    private static String applyTransforms(String source, List<String> transforms) {
        String value = source;
        for (String transform : transforms) {
            value = switch (transform) {
                case "utf8toUnicode" -> utf8ToUnicode(value);
                case "urlDecodeUni" -> urlDecodeUni(value);
                case "removeNulls" -> value.replace("\u0000", "");
                case "cmdLine" -> commandLine(value);
                case "jsDecode" -> jsDecode(value);
                case "htmlEntityDecode" -> htmlEntityDecode(value);
                case "cssDecode" -> cssDecode(value);
                case "replaceComments" -> replaceComments(value);
                default -> value;
            };
        }
        return value;
    }

    /**
     * Models ModSecurity t:utf8toUnicode: UTF-8 characters outside ASCII are
     * represented as %uHHHH so that the following urlDecodeUni step can apply
     * its full-width ASCII mapping.
     */
    private static String utf8ToUnicode(String input) {
        StringBuilder out = new StringBuilder(input.length());
        for (int offset = 0; offset < input.length();) {
            int codePoint = input.codePointAt(offset);
            offset += Character.charCount(codePoint);
            if (codePoint >= 0x80 && codePoint <= 0xFFFF) {
                out.append("%u").append(String.format(Locale.ROOT, "%04x", codePoint));
            } else if (codePoint > 0xFFFF) {
                out.append("%u").append(Integer.toHexString(codePoint));
            } else {
                out.append((char) codePoint);
            }
        }
        return out.toString();
    }

    /**
     * URL-decodes %XX and IIS-style %uXXXX. ModSecurity maps full-width ASCII
     * code points U+FF01..U+FF5E to ASCII U+0021..U+007E; other %u values
     * fall back to their low byte when no Unicode map is configured.
     */
    private static String urlDecodeUni(String input) {
        Matcher unicode = Pattern.compile("(?i)%u([0-9a-f]{4,6})").matcher(input);
        StringBuffer intermediate = new StringBuffer();
        while (unicode.find()) {
            int codePoint;
            try {
                codePoint = Integer.parseInt(unicode.group(1), 16);
            } catch (NumberFormatException ex) {
                unicode.appendReplacement(intermediate, Matcher.quoteReplacement(unicode.group()));
                continue;
            }
            int decoded = (codePoint >= 0xFF01 && codePoint <= 0xFF5E)
                    ? codePoint - 0xFEE0
                    : codePoint & 0xFF;
            unicode.appendReplacement(intermediate,
                    Matcher.quoteReplacement(new String(Character.toChars(decoded))));
        }
        unicode.appendTail(intermediate);
        try {
            return URLDecoder.decode(intermediate.toString(), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            // Keep malformed percent sequences rather than losing all decoding.
            return decodeValidPercentRuns(intermediate.toString());
        }
    }

    private static String decodeValidPercentRuns(String input) {
        StringBuilder out = new StringBuilder(input.length());
        for (int i = 0; i < input.length();) {
            if (input.charAt(i) != '%' || i + 2 >= input.length()
                    || !isHex(input.charAt(i + 1)) || !isHex(input.charAt(i + 2))) {
                out.append(input.charAt(i++));
                continue;
            }
            int start = i;
            while (i + 2 < input.length() && input.charAt(i) == '%'
                    && isHex(input.charAt(i + 1)) && isHex(input.charAt(i + 2))) {
                i += 3;
            }
            try {
                out.append(URLDecoder.decode(input.substring(start, i), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ex) {
                out.append(input, start, i);
            }
        }
        return out.toString();
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static String commandLine(String input) {
        // Approximation of ModSecurity t:cmdLine: remove shell escaping
        // backslashes/quotes/carets, normalize separators and whitespace.
        String value = input.replace("\\", "");
        value = value.replace("\"", "").replace("'", "").replace("^", "");
        value = value.replaceAll("\\s+([/(])", "$1");
        value = value.replace(',', ' ').replace(';', ' ');
        value = value.replaceAll("\\s+", " ");
        return value.toLowerCase(Locale.ROOT).trim();
    }

    private static String jsDecode(String input) {
        Matcher hex = Pattern.compile("(?i)\\\\x([0-9a-f]{2})").matcher(input);
        StringBuffer out = new StringBuffer();
        while (hex.find()) {
            char decoded = (char) Integer.parseInt(hex.group(1), 16);
            hex.appendReplacement(out, Matcher.quoteReplacement(String.valueOf(decoded)));
        }
        hex.appendTail(out);
        Matcher unicode = Pattern.compile("(?i)\\\\u([0-9a-f]{4})").matcher(out.toString());
        StringBuffer finalOut = new StringBuffer();
        while (unicode.find()) {
            char decoded = (char) Integer.parseInt(unicode.group(1), 16);
            unicode.appendReplacement(finalOut, Matcher.quoteReplacement(String.valueOf(decoded)));
        }
        unicode.appendTail(finalOut);
        return finalOut.toString();
    }

    private static String htmlEntityDecode(String input) {
        String value = input
                .replaceAll("(?i)&lt;", "<")
                .replaceAll("(?i)&gt;", ">")
                .replaceAll("(?i)&quot;", "\"")
                .replaceAll("(?i)&apos;", "'")
                .replaceAll("(?i)&#39;", "'")
                .replaceAll("(?i)&amp;", "&");
        Matcher numeric = Pattern.compile("&#(x[0-9a-f]+|[0-9]+);?", Pattern.CASE_INSENSITIVE).matcher(value);
        StringBuffer out = new StringBuffer();
        while (numeric.find()) {
            try {
                String token = numeric.group(1);
                int codePoint = token.toLowerCase(Locale.ROOT).startsWith("x")
                        ? Integer.parseInt(token.substring(1), 16)
                        : Integer.parseInt(token);
                String replacement = Character.isValidCodePoint(codePoint)
                        ? new String(Character.toChars(codePoint)) : numeric.group();
                numeric.appendReplacement(out, Matcher.quoteReplacement(replacement));
            } catch (RuntimeException ex) {
                numeric.appendReplacement(out, Matcher.quoteReplacement(numeric.group()));
            }
        }
        numeric.appendTail(out);
        return out.toString();
    }

    private static String cssDecode(String input) {
        Matcher matcher = Pattern.compile("(?i)\\\\([0-9a-f]{1,6})\\s?").matcher(input);
        StringBuffer out = new StringBuffer();
        while (matcher.find()) {
            try {
                int codePoint = Integer.parseInt(matcher.group(1), 16);
                String replacement = Character.isValidCodePoint(codePoint)
                        ? new String(Character.toChars(codePoint)) : matcher.group();
                matcher.appendReplacement(out, Matcher.quoteReplacement(replacement));
            } catch (RuntimeException ex) {
                matcher.appendReplacement(out, Matcher.quoteReplacement(matcher.group()));
            }
        }
        matcher.appendTail(out);
        return out.toString();
    }

    private static String replaceComments(String input) {
        // t:replaceComments removes C-style /* ... */ comments. Do not strip
        // SQL '#' or '--' sequences: they can occur inside quoted test values
        // (for example the 942160 benchmark/sleep regression cases).
        return input.replaceAll("(?s)/\\*.*?(?:\\*/|$)", " ");
    }

    private static boolean operatorMatches(String operator, String value, String pattern) {
        return switch (operator) {
            case "@rx" -> regex(pattern).matcher(value).find();
            case "@pm" -> phraseMatch(value, pattern);
            default -> false;
        };
    }

    private static Pattern regex(String expression) {
        return REGEX_CACHE.computeIfAbsent(expression, key -> Pattern.compile(key));
    }

    private static boolean phraseMatch(String value, String phrases) {
        String haystack = value.toLowerCase(Locale.ROOT);
        for (String phrase : phrases.trim().split("\\s+")) {
            if (!phrase.isEmpty() && haystack.contains(phrase.toLowerCase(Locale.ROOT))) return true;
        }
        return false;
    }
}
