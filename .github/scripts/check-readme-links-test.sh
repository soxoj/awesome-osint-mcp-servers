#!/usr/bin/env bash
# Proves check-readme-links.sh against a temporary Markdown fixture and a
# local server. Not part of the weekly workflow.
set -u
set -o pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/.github/scripts/check-readme-links.sh"

fail() {
  echo "FAIL: $*" >&2
  if [[ -n "${SUMMARY:-}" && -f "${SUMMARY:-}" ]]; then
    echo "----- summary -----" >&2
    cat "$SUMMARY" >&2
  fi
  if [[ -n "${STDERR_FILE:-}" && -f "${STDERR_FILE:-}" ]]; then
    echo "----- stderr -----" >&2
    cat "$STDERR_FILE" >&2
  fi
  if [[ -n "${STDOUT_FILE:-}" && -f "${STDOUT_FILE:-}" ]]; then
    echo "----- stdout -----" >&2
    cat "$STDOUT_FILE" >&2
  fi
  exit 1
}

tmpdir=$(mktemp -d)
spid=
cleanup() {
  if [[ -n "$spid" ]]; then
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
  fi
  rm -rf "$tmpdir"
}
trap cleanup EXIT

REAL_CURL=$(command -v curl)
[[ -n "$REAL_CURL" ]] || fail "curl is required"
CURL_LOG="$tmpdir/curl.log"
SUMMARY="$tmpdir/summary.md"
STDOUT_FILE="$tmpdir/stdout.txt"
STDERR_FILE="$tmpdir/stderr.txt"
REQ_LOG="$tmpdir/requests.log"
: > "$CURL_LOG"
: > "$REQ_LOG"

mkdir -p "$tmpdir/bin"
cat > "$tmpdir/bin/curl" << EOF
#!/usr/bin/env bash
{
  printf '%q ' "\$@"
  printf '\\n'
} >> "$CURL_LOG"
exec ${REAL_CURL@Q} "\$@"
EOF
chmod +x "$tmpdir/bin/curl"

cat > "$tmpdir/server.py" << 'PY'
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REQUEST_LOG = os.environ["REQUEST_LOG"]
lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with lock:
            with open(REQUEST_LOG, "a", encoding="utf-8") as fh:
                fh.write(path + "\n")
        if path == "/redirect-to-404":
            self._send(302, b"", location="/status-404")
            return
        if path == "/redirect-to-200":
            self._send(302, b"", location="/status-200")
            return
        codes = {
            "/status-200": 200,
            "/status-403": 403,
            "/status-406": 406,
            "/status-429": 429,
            "/status-500": 500,
            "/status-404": 404,
            "/status-410": 410,
            "/only-ref": 200,
        }
        code = codes.get(path)
        if code is None:
            code = 500
        body = f"{code}\n".encode()
        self._send(code, body)

    def _send(self, code, body, location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
PY

PYTHONUNBUFFERED=1 REQUEST_LOG="$REQ_LOG" python3 "$tmpdir/server.py" > "$tmpdir/port.txt" &
spid=$!
port=
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if [[ -s "$tmpdir/port.txt" ]]; then
    port=$(tr -d '[:space:]' < "$tmpdir/port.txt")
    break
  fi
  sleep 0.05
done
[[ -n "$port" ]] || fail "server did not print a port"
base="http://127.0.0.1:${port}"

cat > "$tmpdir/fixture.md" << EOF
# Fixture

[![badge](${base}/status-200)](${base}/status-200)

- [ok](${base}/status-200) — repeated markdown link
- [forbidden](${base}/status-403) — bot block
- [not acceptable](${base}/status-406) — bot block
- [rate](${base}/status-429) — rate limit
- [err](${base}/status-500) — server error
- [missing](${base}/status-404) — gone page
- [missing again](${base}/status-404) — same destination
- Bare duplicate: ${base}/status-404
- [gone](${base}/status-410)
- [redirect](${base}/redirect-to-404)
- [redirect ok](${base}/redirect-to-200)
- [unresolved](https://readme-link-check.invalid/missing)
- [anchor](#section)
- [relative](LICENSE)
- Skip inline code: \`git+https://inline.example/not-a-link.git\`
- MCP bare inconclusive: ${base}/status-403

[only ref]: ${base}/only-ref

\`\`\`
https://fenced.example/not-a-link
\`\`\`

<${base}/status-200>
EOF

export PATH="$tmpdir/bin:$PATH"
export GITHUB_STEP_SUMMARY="$SUMMARY"
# A closed proxy must not hide localhost statuses or turn .invalid into a
# connect error. The checker disables proxying.
export http_proxy="http://127.0.0.1:9"
export https_proxy="http://127.0.0.1:9"
export all_proxy="http://127.0.0.1:9"
export HTTP_PROXY="http://127.0.0.1:9"
export HTTPS_PROXY="http://127.0.0.1:9"
export ALL_PROXY="http://127.0.0.1:9"
export LINK_CHECK_PARALLEL=4

list=$(bash "$SCRIPT" --list "$tmpdir/fixture.md")
count_lines() {
  printf '%s\n' "$list" | grep -F -c "$1" || true
}
[[ "$(count_lines "${base}/status-404")" == "1" ]] || fail "404 destination was not deduplicated in --list"
printf '%s\n' "$list" | grep -F -q "${base}/status-403" || fail "missing 403 destination"
printf '%s\n' "$list" | grep -F -q "${base}/only-ref" || fail "reference link was not extracted"
printf '%s\n' "$list" | grep -F -q "https://readme-link-check.invalid/missing" || fail "invalid host was not extracted"
if printf '%s\n' "$list" | grep -F -q "fenced.example"; then
  fail "fenced code URL was extracted"
fi
if printf '%s\n' "$list" | grep -F -q "inline.example"; then
  fail "inline code URL was extracted"
fi
if printf '%s\n' "$list" | grep -F -q "LICENSE"; then
  fail "relative link was extracted"
fi

: > "$SUMMARY"
set +e
bash "$SCRIPT" "$tmpdir/fixture.md" > "$STDOUT_FILE" 2> "$STDERR_FILE"
ec=$?
set -e
[[ "$ec" -ne 0 ]] || fail "expected non-zero exit when broken links exist, got $ec"

assert_summary_once() {
  local url="$1"
  local n
  n=$(grep -F -o "$url" "$SUMMARY" | wc -l | tr -d '[:space:]')
  [[ "$n" == "1" ]] || fail "expected $url once in summary, found $n"
}
assert_summary_absent() {
  local url="$1"
  if grep -F -q "$url" "$SUMMARY"; then
    fail "did not expect $url in summary"
  fi
}

assert_summary_once "${base}/status-404"
assert_summary_once "${base}/status-410"
assert_summary_once "${base}/redirect-to-404"
assert_summary_once "https://readme-link-check.invalid/missing"
assert_summary_absent "${base}/status-200"
assert_summary_absent "${base}/status-403"
assert_summary_absent "${base}/status-406"
assert_summary_absent "${base}/status-429"
assert_summary_absent "${base}/status-500"
assert_summary_absent "${base}/redirect-to-200"
assert_summary_absent "${base}/only-ref"

grep -F -q -- "- \`${base}/status-404\` — HTTP 404" "$SUMMARY" || fail "404 reason missing"
grep -F -q -- "- \`${base}/status-410\` — HTTP 410" "$SUMMARY" || fail "410 reason missing"
grep -F -q -- "- \`${base}/redirect-to-404\` — HTTP 404" "$SUMMARY" || fail "redirect-to-404 reason missing"
grep -F -q -- "- \`https://readme-link-check.invalid/missing\` — could not resolve host (curl exit 6, confirmed on retry)" "$SUMMARY" || fail "DNS reason missing"
summary_items=$(grep -c '^- `' "$SUMMARY" || true)
[[ "$summary_items" == "4" ]] || fail "expected 4 summary items, found $summary_items"

grep -F -q $'inconclusive\t'"${base}/status-403"$'\tHTTP 403' "$STDERR_FILE" || fail "403 not logged inconclusive"
grep -F -q $'inconclusive\t'"${base}/status-406"$'\tHTTP 406' "$STDERR_FILE" || fail "406 not logged inconclusive"
grep -F -q $'inconclusive\t'"${base}/status-429"$'\tHTTP 429' "$STDERR_FILE" || fail "429 not logged inconclusive"
grep -F -q $'inconclusive\t'"${base}/status-500"$'\tHTTP 500' "$STDERR_FILE" || fail "500 not logged inconclusive"
if grep -F -q $'inconclusive\t'"${base}/status-404" "$STDERR_FILE"; then
  fail "404 was logged inconclusive"
fi
grep -F -q $'retry\t'"https://readme-link-check.invalid/missing"$'\tcurl exit 6' "$STDERR_FILE" || fail "DNS failure was not retried"

grep -F -q $'ok\t'"${base}/status-200"$'\tHTTP 200' "$STDOUT_FILE" || fail "200 was not ok"
grep -F -q $'broken\t'"${base}/status-404" "$STDOUT_FILE" || fail "404 was not broken on stdout"
if grep -F -q "${base}/status-403" "$STDOUT_FILE"; then
  fail "403 leaked onto stdout"
fi

# One curl invocation per destination. Redirects are followed inside that call.
# .invalid is probed twice. Repeated URLs are not probed again.
curl_count() {
  grep -F -c "$1" "$CURL_LOG" || true
}
[[ "$(curl_count "${base}/status-404")" == "1" ]] || fail "404 was fetched $(curl_count "${base}/status-404") times"
[[ "$(curl_count "${base}/status-403")" == "1" ]] || fail "403 was fetched more than once or not at all"
[[ "$(curl_count "${base}/status-500")" == "1" ]] || fail "500 should be a single attempt"
[[ "$(curl_count "https://readme-link-check.invalid/missing")" == "2" ]] || fail "DNS failure should be tried twice, got $(curl_count "https://readme-link-check.invalid/missing")"
[[ "$(curl_count "${base}/redirect-to-404")" == "1" ]] || fail "redirect should be one curl invocation"
if grep -F -q "fenced.example" "$CURL_LOG"; then
  fail "fenced URL was requested"
fi
if grep -E '(^| )(--fail|-f|--head|-I|--request|-X)( |$)' "$CURL_LOG"; then
  fail "curl was invoked with a method switch, HEAD, or --fail"
fi
grep -F -q -- "--location" "$CURL_LOG" || fail "curl did not follow redirects"
grep -F -q -- "--noproxy" "$CURL_LOG" || fail "curl did not disable proxy hosts"
grep -F -q -- "--proxy" "$CURL_LOG" || fail "curl did not clear the proxy"
grep -F -q -- "--output" "$CURL_LOG" || fail "curl did not discard the body"
grep -F -q -- "/dev/null" "$CURL_LOG" || fail "curl output was not /dev/null"
grep -F -q -- "--connect-timeout" "$CURL_LOG" || fail "curl connect timeout missing"
grep -F -q -- "--max-time" "$CURL_LOG" || fail "curl max time missing"

# Direct GET plus the followed redirect both hit /status-404.
status_404_hits=$(grep -F -c -x "/status-404" "$REQ_LOG" || true)
[[ "$status_404_hits" == "2" ]] || fail "expected server to see /status-404 twice, saw $status_404_hits"
grep -F -x -q "/redirect-to-404" "$REQ_LOG" || fail "server did not see the redirect source"

# Drop the broken destinations and expect a clean run.
cat > "$tmpdir/fixture-ok.md" << EOF
# Fixture

- [ok](${base}/status-200)
- [ok again](${base}/status-200)
- [forbidden](${base}/status-403)
- [not acceptable](${base}/status-406)
- [rate](${base}/status-429)
- [err](${base}/status-500)
- [redirect ok](${base}/redirect-to-200)
- [anchor](#section)
- Skip inline code: \`git+https://inline.example/not-a-link.git\`

\`\`\`
https://fenced.example/not-a-link
\`\`\`
EOF

: > "$SUMMARY"
: > "$CURL_LOG"
set +e
bash "$SCRIPT" "$tmpdir/fixture-ok.md" > "$STDOUT_FILE" 2> "$STDERR_FILE"
ec=$?
set -e
[[ "$ec" -eq 0 ]] || fail "expected exit 0 after removing broken links, got $ec"
grep -F -q "No broken HTTP(S) links." "$SUMMARY" || fail "clean run did not report an empty broken list"
if grep -E 'status-404|status-410|redirect-to-404|readme-link-check.invalid' "$SUMMARY"; then
  fail "clean summary still lists a broken destination"
fi
grep -F -q $'inconclusive\t'"${base}/status-403" "$STDERR_FILE" || fail "clean run dropped inconclusive logs"
if grep -F -q "readme-link-check.invalid" "$CURL_LOG"; then
  fail "clean run still requested .invalid"
fi

echo "ok"
