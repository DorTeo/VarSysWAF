package waf.seclang;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Reads the repository's deliberately small, multi-line SecRule subset. */
public final class SecLangLoader {

    private static final Set<String> SUPPORTED_OPERATORS = Set.of("@rx", "@pm");
    private static final Set<String> SUPPORTED_TRANSFORMS = Set.of(
            "none", "utf8toUnicode", "urlDecodeUni", "removeNulls",
            "cmdLine", "jsDecode", "htmlEntityDecode", "cssDecode",
            "replaceComments");
    private static final Set<String> SUPPORTED_TARGETS = Set.of(
            "REQUEST_URI_RAW", "REQUEST_URI", "REQUEST_FILENAME", "REQUEST_LINE",
            "REQUEST_HEADERS", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES",
            "ARGS", "ARGS_NAMES", "FILES", "XML");
    private static final Set<String> METADATA_ACTIONS = Set.of(
            "capture", "logdata", "tag", "ver", "setvar", "multiMatch",
            "severity", "id", "phase", "msg", "block", "log");

    private SecLangLoader() {}

    public static LoadResult load(Path ruleFile) throws IOException {
        List<Rule> loaded = new ArrayList<>();
        List<Skipped> skipped = new ArrayList<>();

        for (String statement : readStatements(ruleFile)) {
            String id = findId(statement);
            try {
                loaded.add(parseRule(statement));
            } catch (IllegalArgumentException ex) {
                skipped.add(new Skipped(id, ex.getMessage() == null
                        ? "Unsupported or invalid rule" : ex.getMessage()));
            }
        }
        return new LoadResult(List.copyOf(loaded), List.copyOf(skipped));
    }

    /** Joins physical lines ending in backslash into complete SecRule statements. */
    private static List<String> readStatements(Path file) throws IOException {
        List<String> statements = new ArrayList<>();
        StringBuilder current = new StringBuilder();

        for (String physical : Files.readAllLines(file)) {
            String line = physical.trim();
            if (line.isEmpty() || (line.startsWith("#") && current.isEmpty())) {
                continue;
            }

            boolean continuation = line.endsWith("\\");
            if (continuation) {
                line = line.substring(0, line.length() - 1).stripTrailing();
            }

            if (!current.isEmpty()) current.append(' ');
            current.append(line);

            if (!continuation) {
                statements.add(current.toString());
                current.setLength(0);
            }
        }

        if (!current.isEmpty()) {
            throw new IllegalArgumentException("Rule file ends with an unfinished continuation.");
        }
        return statements;
    }

    private static Rule parseRule(String statement) {
        String text = statement.trim();
        if (!text.startsWith("SecRule ")) {
            throw new IllegalArgumentException("Statement does not start with SecRule");
        }

        int targetEnd = firstWhitespace(text, "SecRule ".length());
        if (targetEnd < 0) throw new IllegalArgumentException("Missing rule target");
        String targetExpression = text.substring("SecRule ".length(), targetEnd).trim();

        Quoted operatorQuoted = readDoubleQuoted(text, skipWhitespace(text, targetEnd));
        Quoted actionsQuoted = readDoubleQuoted(text, skipWhitespace(text, operatorQuoted.nextIndex()));
        if (!text.substring(actionsQuoted.nextIndex()).trim().isEmpty()) {
            throw new IllegalArgumentException("Unexpected text after action list");
        }

        String operatorText = operatorQuoted.value().trim();
        int operatorSpace = firstWhitespace(operatorText, 0);
        if (operatorSpace < 0) throw new IllegalArgumentException("Operator argument is missing");
        String operator = operatorText.substring(0, operatorSpace).trim();
        String pattern = operatorText.substring(operatorSpace).trim();
        if (!SUPPORTED_OPERATORS.contains(operator)) {
            throw new IllegalArgumentException("Unsupported operator: " + operator);
        }
        if (pattern.isEmpty()) throw new IllegalArgumentException("Empty operator pattern");
        if (operator.equals("@rx")) {
            try {
                Pattern.compile(pattern);
            } catch (PatternSyntaxException ex) {
                throw new IllegalArgumentException("Invalid Java regular expression: " + ex.getDescription());
            }
        }

        List<String> targets = splitTargets(targetExpression);
        List<String> transforms = new ArrayList<>();
        String id = null;
        String msg = "";
        String severity = "";
        int phase = 2;
        boolean block = false;
        boolean log = false;

        for (String rawAction : splitActions(actionsQuoted.value())) {
            String action = rawAction.trim();
            if (action.isEmpty()) continue;
            int colon = action.indexOf(':');
            String name = (colon < 0 ? action : action.substring(0, colon)).trim();
            String value = colon < 0 ? "" : unquote(action.substring(colon + 1).trim());

            switch (name.toLowerCase(Locale.ROOT)) {
                case "id" -> id = value;
                case "phase" -> {
                    try { phase = Integer.parseInt(value); }
                    catch (NumberFormatException ex) { throw new IllegalArgumentException("Invalid phase: " + value); }
                }
                case "msg" -> msg = value;
                case "severity" -> severity = value;
                case "t" -> {
                    if (!SUPPORTED_TRANSFORMS.contains(value)) {
                        throw new IllegalArgumentException("Unsupported transformation: t:" + value);
                    }
                    if (value.equals("none")) transforms.clear();
                    else transforms.add(value);
                }
                case "block" -> block = true;
                case "log" -> log = true;
                case "capture", "logdata", "tag", "ver", "setvar", "multimatch" -> {
                    // Metadata / CRS scoring configuration. Severity below is used for score.
                }
                default -> {
                    if (!METADATA_ACTIONS.contains(name.toLowerCase(Locale.ROOT))) {
                        throw new IllegalArgumentException("Unsupported action: " + name);
                    }
                }
            }
        }

        if (id == null || id.isBlank()) throw new IllegalArgumentException("Rule has no id");
        if (phase != 1 && phase != 2) throw new IllegalArgumentException("Only phase 1 and 2 are supported");

        int score = scoreForSeverity(severity);
        if (score == 0) {
            // In this CRS subset, score is expressed by severity plus setvar actions.
            // Rules without a recognized severity are skipped rather than silently scored incorrectly.
            throw new IllegalArgumentException("Missing or unsupported CRS severity: " + severity);
        }

        return new Rule(id, msg, operator, transforms, targets, phase, score, block, log, pattern);
    }

    private static int scoreForSeverity(String severity) {
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 5;
            case "ERROR" -> 4;
            case "WARNING" -> 3;
            case "NOTICE" -> 2;
            default -> 0;
        };
    }

    private static List<String> splitTargets(String expression) {
        List<String> result = new ArrayList<>();
        for (String raw : expression.split("\\|")) {
            String target = raw.trim();
            if (target.isEmpty()) throw new IllegalArgumentException("Empty target in variable list");
            String positive = target.startsWith("!") ? target.substring(1) : target;
            String base = positive;
            int colon = base.indexOf(':');
            if (colon >= 0) base = base.substring(0, colon);
            if (!SUPPORTED_TARGETS.contains(base)) {
                throw new IllegalArgumentException("Unsupported target: " + target);
            }
            result.add(target);
        }
        return result;
    }

    /** Splits action parameters on commas, but keeps commas inside single-quoted values. */
    private static List<String> splitActions(String input) {
        List<String> result = new ArrayList<>();
        StringBuilder part = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escaped = false;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (escaped) {
                part.append(c);
                escaped = false;
                continue;
            }
            if (c == '\\') {
                part.append(c);
                escaped = true;
                continue;
            }
            if (c == '\'' && !inDouble) inSingle = !inSingle;
            else if (c == '"' && !inSingle) inDouble = !inDouble;

            if (c == ',' && !inSingle && !inDouble) {
                result.add(part.toString().trim());
                part.setLength(0);
            } else {
                part.append(c);
            }
        }
        if (inSingle || inDouble) throw new IllegalArgumentException("Unclosed quote in actions");
        if (!part.isEmpty()) result.add(part.toString().trim());
        return result;
    }

    private static Quoted readDoubleQuoted(String text, int start) {
        if (start >= text.length() || text.charAt(start) != '"') {
            throw new IllegalArgumentException("Expected double-quoted SecRule argument");
        }
        StringBuilder value = new StringBuilder();
        boolean escaped = false;
        for (int i = start + 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (escaped) {
                value.append('\\').append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return new Quoted(value.toString(), i + 1);
            } else {
                value.append(c);
            }
        }
        throw new IllegalArgumentException("Unclosed double quote in SecRule");
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.charAt(0) == '\'' && value.charAt(value.length() - 1) == '\'') {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    private static int firstWhitespace(String value, int from) {
        for (int i = from; i < value.length(); i++) {
            if (Character.isWhitespace(value.charAt(i))) return i;
        }
        return -1;
    }

    private static int skipWhitespace(String value, int from) {
        int i = from;
        while (i < value.length() && Character.isWhitespace(value.charAt(i))) i++;
        return i;
    }

    private static String findId(String statement) {
        var matcher = Pattern.compile("\\bid\\s*:\\s*([0-9]+)").matcher(statement);
        return matcher.find() ? matcher.group(1) : "unknown";
    }

    private record Quoted(String value, int nextIndex) {}
}
