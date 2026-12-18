package waf.seclang;

import java.util.List;

public record Rule(
        String id,
        String msg,
        String operator,
        List<String> transforms,
        List<String> targets,
        int phase,
        int score,
        boolean block,
        boolean log,
        String pattern) {

    public Rule {
        transforms = List.copyOf(transforms);
        targets = List.copyOf(targets);
    }
}
