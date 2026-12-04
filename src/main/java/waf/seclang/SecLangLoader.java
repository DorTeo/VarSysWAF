package waf.seclang;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

public final class SecLangLoader {

    public static LoadResult load(Path ruleFile) throws IOException {
        return new LoadResult(List.of(), List.of());
    }
}
