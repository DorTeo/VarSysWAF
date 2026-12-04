package waf.engine;

import java.util.List;
import waf.request.Request;
import waf.seclang.Rule;

public final class Engine {

    public Engine(List<Rule> rules, int threshold) {
    }

    public Verdict evaluate(Request request) {
        return new Verdict(0, false, List.of());
    }
}
