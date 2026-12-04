# WAF engine

A small web application firewall in Java. It reads OWASP CRS rules and blocks requests that look like attacks.

The plumbing is done, but the actual engine is still missing. Start in `src/main/java/waf/seclang/SecLangLoader.java`.

## What's left to build

Three methods, in this order:

1. `seclang/SecLangLoader.load` reads `rules/crs-subset.conf` and sorts the rules into loaded and skipped.
2. `request/Request.from` pulls the headers, cookies and arguments (query and form body) out of the request.
3. `engine/Engine.evaluate` runs every rule on the request, adds up the scores and blocks once the threshold is hit.

What the engine has to support comes from the variables, operators, transformations and actions in `rules/crs-subset.conf`. Each one is explained in the [guides](#guides).

Heads up: the class names, the `/waf/rules` endpoint and the `X-Waf-*` headers stay as they are. `Host` and `tools/replay.py` need them.

## Trying it out

Start the WAF from the repo root:

    .\gradlew.bat run

Then fire the test requests at it:

    python tools\replay.py http://127.0.0.1:5081

Done means 15 rules loaded and 211 out of 211 rows replayed.

## Guides

- [SecRule syntax](https://modsecurity.org/docs/3-reference-manual/3-2-configuration-directives/index.html#secrule)
- [Variables](https://modsecurity.org/docs/3-reference-manual/3-3-variables/index.html)
- [Transformation functions](https://modsecurity.org/docs/3-reference-manual/3-4-transformation-functions/index.html)
- [Actions](https://modsecurity.org/docs/3-reference-manual/3-5-actions/index.html)
- [Operators](https://modsecurity.org/docs/3-reference-manual/3-6-operators/index.html)
- [CRS anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)
- [Java `Pattern`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/regex/Pattern.html)
- [Java `HttpExchange`](https://docs.oracle.com/en/java/javase/21/docs/api/jdk.httpserver/com/sun/net/httpserver/HttpExchange.html)
- [Java `URLDecoder`](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/URLDecoder.html)
