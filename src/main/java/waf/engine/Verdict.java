package waf.engine;

import java.util.List;

public record Verdict(int score, boolean blocked, List<String> ruleIds) {}
