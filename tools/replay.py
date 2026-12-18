import argparse
import collections
import json
import socket
import statistics
import urllib.parse
import urllib.request

TEST_ROWS = "data/traffic.jsonl"

# HttpServer's URI parser rejects some characters when they are sent raw in
# the HTTP request-target (for example '\\', '<', '>', spaces and '[' / ']')
# before the WAF handler can inspect them. Encode only characters that are not
# legal raw URI characters, preserving existing %HH escapes and URI delimiters.
URI_SAFE = "/%?=&;:+,$@!~*'()-._"

def encode_request_target(uri):
    return urllib.parse.quote(uri, safe=URI_SAFE)

def send(host, port, row):
    headers = dict(row.get("headers") or {})
    body = row.get("body")
    request_target = encode_request_target(row["uri"])
    lines = [f"{row['method']} {request_target} HTTP/1.1", f"Host: {host}:{port}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    data = b""
    if body is not None:
        data = body.encode("utf-8", "surrogateescape")
        if not any(k.lower() == "content-type" for k in headers):
            lines.append("Content-Type: application/x-www-form-urlencoded")
        lines.append(f"Content-Length: {len(data)}")
    lines.append("Connection: close")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "surrogateescape") + data
    resp = b""
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(raw)
        while chunk := s.recv(65536):
            resp += chunk
    head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    status = int(head[0].split(" ")[1]) if head[0].startswith("HTTP/") else 0
    hdrs = {}
    for line in head[1:]:
        name, _, value = line.partition(":")
        hdrs[name.strip().lower()] = value.strip()
    return status, hdrs

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--warmup", action="store_true", help="send all rows once before the counted run")
    args = ap.parse_args()

    u = urllib.parse.urlsplit(args.url)
    host, port = u.hostname, u.port or 80
    with urllib.request.urlopen(args.url.rstrip("/") + "/waf/rules") as r:
        loaded = set(json.load(r)["loaded"])
    rows = [json.loads(line) for line in open(TEST_ROWS, encoding="utf-8") if line.strip()]
    used = [row for row in rows if row["rule_id"] in loaded]
    if args.warmup:
        for row in used:
            send(host, port, row)
    counts = collections.Counter()
    notes = []
    micros = []
    for row in used:
        status, hdrs = send(host, port, row)
        test = f"{row['rule_id']}-{row['test_id']}"
        if "x-waf-score" not in hdrs:
            kind = "parser reject" if status == 400 else f"host error {status}"
            counts[kind] += 1
            notes.append(f"{kind:16} {test:10} {row['desc']}")
            continue
        micros.append(int(hdrs.get("x-waf-micros", "0")))
        fired = set(filter(None, hdrs.get("x-waf-rules", "").split(",")))
        hit = row["rule_id"] in fired
        if row["expected"] == "attack":
            counts["attack detected" if hit else "attack missed"] += 1
            if not hit:
                notes.append(f"{'attack missed':16} {test:10} {row['desc']}")
        else:
            counts["benign false positive" if hit else "benign clean"] += 1
            if hit:
                notes.append(f"{'false positive':16} {test:10} {row['desc']}")
    detected, missed = counts["attack detected"], counts["attack missed"]
    clean, fp = counts["benign clean"], counts["benign false positive"]
    print(f"Rules loaded: {len(loaded)}. Rows replayed: {len(used)} of {len(rows)}.")
    if detected + missed:
        print(f"Attacks detected: {detected} of {detected + missed} ({100 * detected / (detected + missed):.1f} %)")
    if clean + fp:
        print(f"Benign without false positive: {clean} of {clean + fp} ({100 * clean / (clean + fp):.1f} %)")
    for kind, n in sorted(counts.items()):
        if kind.startswith(("parser", "host")):
            print(f"{kind.capitalize()}: {n}")
    if len(micros) >= 2:
        p95 = statistics.quantiles(micros, n=20)[18]
        print(f"Engine time per request: median {statistics.median(micros):.0f} us, p95 {p95:.0f} us")
    for note in notes:
        print("  " + note)

if __name__ == "__main__":
    main()
