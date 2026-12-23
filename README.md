# WAF engine

A small web application firewall in Java. It reads OWASP CRS rules and blocks requests that look like attacks.

The engine runs 15 rules from the OWASP Core Rule Set (CRS) 4.30.0. It works as a reverse proxy in front of an API.

## How it fits together

1. `seclang/SecLangLoader.load` reads `rules/crs-subset.conf` and sorts the rules into loaded and skipped.
2. `request/Request.from` pulls the headers, cookies and arguments (query, form body and JSON body) out of the request.
3. `engine/Engine.evaluate` runs every rule on the request, adds up the scores and blocks once the threshold of 5 is hit.
4. `host/Host` answers a blocked request with 403 and forwards every other request to the API.

## Trying it out

Java 21 is needed. Start the WAF from the repo root:

    .\gradlew.bat run

Without `API_URL`, the WAF answers as a small demo API. Set `API_URL` to forward passed requests to a real API.

`/waf/rules` lists the loaded and skipped rules.

## Reproducing the tests

The WAF must be running. The Python scripts need no extra packages.

### CRS regression tests

    python tools\replay.py --warmup http://127.0.0.1:5081

Expected result:

    Rules loaded: 15. Rows replayed: 211 of 211.
    Attacks detected: 153 of 154 (99.4 %)
    Benign without false positive: 52 of 53 (98.1 %)
    Parser reject: 4

The engine time depends on the computer.

- **Parser rejects:** the JDK HTTP server answers 400 to a raw `\` or `<` in the URL. The engine never sees rows `930110-8`, `930110-12`, `934130-7` and `941110-2`.
- **Missed attack `941110-8`:** the server reads header bytes as ISO-8859-1, so the full-width characters in the cookie name are lost.
- **False positive `941180-7`:** in the full CRS, rule `941010` prevents this match. That rule is not in the subset.

### Attacks outside the subset

    python tools\extra_attacks.py http://127.0.0.1:5081

Expected result: 3 of 12 blocked. The other attacks need CRS rules that are not in the subset.

## Known gaps

- Only form and JSON bodies are inspected. Any other body, a body without a `Content-Type` and invalid JSON are forwarded without a body check.
- `FILES` and `XML` targets are accepted but give no values.
- `multiMatch` is accepted but has no effect.
- An exclusion such as `!REQUEST_HEADERS:Referer` also excludes arguments and cookies with that name.
- The `X-Waf-*` response headers and `/waf/rules` are for diagnostics. They show an attacker which rules exist and which rule matched, so they must be off in production. There is no setting for this yet.

## Third-party content

- `rules/crs-subset.conf` holds 15 unmodified rules from the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) 4.30.0.
- `data/traffic.jsonl` holds the CRS 4.30.0 regression tests for those rules, converted from YAML to JSON. Each row has a `source` link.

Both are copyright of the OWASP CRS project and use the Apache License 2.0. See `rules/LICENSE-CRS`.

## Guides

- [SecRule syntax](https://modsecurity.org/docs/3-reference-manual/3-2-configuration-directives/index.html#secrule)
- [Variables](https://modsecurity.org/docs/3-reference-manual/3-3-variables/index.html)
- [Transformation functions](https://modsecurity.org/docs/3-reference-manual/3-4-transformation-functions/index.html)
- [Actions](https://modsecurity.org/docs/3-reference-manual/3-5-actions/index.html)
- [Operators](https://modsecurity.org/docs/3-reference-manual/3-6-operators/index.html)
- [CRS anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)
