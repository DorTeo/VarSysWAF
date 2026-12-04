package waf.seclang;

import java.util.List;

public record Rule(
        String id,
        String msg,
        String operator,
        List<String> transforms) {
}
