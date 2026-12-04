package waf.seclang;

import java.util.List;

public record LoadResult(List<Rule> loaded, List<Skipped> skipped) {}
