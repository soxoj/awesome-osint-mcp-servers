#!/usr/bin/env bash
# Check HTTP(S) destinations in a Markdown file.
#
# Destinations are inline link and image targets plus bare HTTP(S) URLs
# (GitHub Flavored Markdown autolinks). Fenced and inline code are ignored.
# Each destination is checked once.
#
# A destination is broken only when:
#   - a completed GET (curl exit 0, redirects followed) ends in HTTP 404 or 410, or
#   - the host cannot be resolved (curl exit 6) on the initial attempt and on one retry.
# Bot blocks, rate limits, server errors, and other transport failures are
# inconclusive. They are logged on stderr and do not fail the run. Hosts are
# not allow-listed: a later 404 or 410 on a host that usually blocks clients
# is still broken.
#
# HTTP status and curl's exit status are kept separate. --fail is not used.
# Response bodies are discarded. Proxy variables are ignored so a local proxy
# cannot turn a DNS failure into a transport error.
#
# Broken links, with reasons, are appended to $GITHUB_STEP_SUMMARY when that
# variable is set (GitHub Actions). The process exits non-zero only after
# every destination has been checked, and only if at least one is broken.
#
# Usage:
#   check-readme-links.sh FILE
#   check-readme-links.sh --list FILE
#
# LINK_CHECK_PARALLEL (default 8) bounds how many destinations are checked at once.

set -u
set -o pipefail

export LC_ALL=C

CONNECT_TIMEOUT=10
MAX_TIME=20
MAX_REDIRS=10
USER_AGENT="awesome-osint-mcp-servers-link-check"
PARALLEL="${LINK_CHECK_PARALLEL:-8}"

usage() {
  echo "usage: check-readme-links.sh FILE" >&2
  echo "       check-readme-links.sh --list FILE" >&2
  exit 2
}

# Print deduplicated HTTP(S) destinations in first-seen order.
extract_urls() {
  awk '
    BEGIN { SQ = sprintf("%c", 39); BT = sprintf("%c", 96) }
    function emit(url,    last) {
      gsub(/^[ \t]+|[ \t]+$/, "", url)
      if (substr(url, 1, 1) == "<") {
        gt = index(url, ">")
        if (gt > 2) url = substr(url, 2, gt - 2)
      } else if (index(url, " ") || index(url, "\t")) {
        sub(/[ \t].*$/, "", url)
      }
      # Trim characters that markdown or punctuation glue onto a bare URL.
      # Done in emit so the scanner regex stays the same on nawk and gawk.
      while (length(url) > 0) {
        last = substr(url, length(url), 1)
        if (last ~ /[.,;:!?]/ || last == "\"" || last == SQ || last == BT || last == "]") {
          url = substr(url, 1, length(url) - 1)
          continue
        }
        break
      }
      if (url ~ /^[Hh][Tt][Tt][Pp][Ss]?:\/\/[^[:space:]]+$/ && !seen[url]++) {
        print url
      }
    }
    {
      sub(/\r$/, "")
      if ($0 ~ /^[[:space:]]*```/) {
        fence = !fence
        next
      }
      if (fence) next
      line = $0
      gsub(/`[^`]*`/, "", line)
      rest = line
      while (match(rest, /\]\([^)]*\)/)) {
        dest = substr(rest, RSTART + 2, RLENGTH - 3)
        emit(dest)
        rest = substr(rest, 1, RSTART - 1) substr(rest, RSTART + RLENGTH)
      }
      while (match(rest, /[Hh][Tt][Tt][Pp][Ss]?:\/\/[^[:space:]<>)]+/)) {
        emit(substr(rest, RSTART, RLENGTH))
        rest = substr(rest, RSTART + RLENGTH)
      }
    }
  ' "$1"
}

# Print "<curl-exit> <http-code>". http-code is 000 when there was no response.
# Does not use --fail, so a 404 stays exit 0 and the status stays visible.
probe() {
  local url="$1"
  local http_code curl_exit
  curl_exit=0
  http_code=$(
    curl -q \
      --silent \
      --globoff \
      --location \
      --output /dev/null \
      --proxy '' \
      --noproxy '*' \
      --proto '=http,https' \
      --proto-redir '=http,https' \
      --connect-timeout "$CONNECT_TIMEOUT" \
      --max-time "$MAX_TIME" \
      --max-redirs "$MAX_REDIRS" \
      --user-agent "$USER_AGENT" \
      --write-out '%{http_code}' \
      -- "$url" 2>/dev/null
  ) || curl_exit=$?
  if [[ ! "$http_code" =~ ^[0-9]{3}$ ]]; then
    http_code=000
  fi
  printf '%s %s\n' "$curl_exit" "$http_code"
}

# Set result_class and result_reason for one URL.
classify() {
  local url="$1"
  local exit1 code1 exit2 code2
  exit1=0
  code1=000
  exit2=0
  code2=000
  IFS=' ' read -r exit1 code1 < <(probe "$url")

  if [[ "$exit1" -eq 0 && ( "$code1" == "404" || "$code1" == "410" ) ]]; then
    result_class=broken
    result_reason="HTTP $code1"
    return 0
  fi

  if [[ "$exit1" -eq 6 ]]; then
    printf 'retry\t%s\tcurl exit 6\n' "$url" >&2
    IFS=' ' read -r exit2 code2 < <(probe "$url")
    if [[ "$exit2" -eq 6 ]]; then
      result_class=broken
      result_reason="could not resolve host (curl exit 6, confirmed on retry)"
      return 0
    fi
    exit1=$exit2
    code1=$code2
    if [[ "$exit1" -eq 0 && ( "$code1" == "404" || "$code1" == "410" ) ]]; then
      result_class=broken
      result_reason="HTTP $code1"
      return 0
    fi
  fi

  if [[ "$exit1" -eq 0 && "$code1" -ge 200 && "$code1" -lt 400 ]]; then
    result_class=ok
    result_reason="HTTP $code1"
    return 0
  fi

  result_class=inconclusive
  if [[ "$exit1" -eq 0 ]]; then
    result_reason="HTTP $code1"
  else
    result_reason="curl exit $exit1"
  fi
}

check_one() {
  local url="$1"
  local outfile="$2"
  result_class=
  result_reason=
  classify "$url"
  printf '%s\n%s\n%s\n' "$result_class" "$result_reason" "$url" > "$outfile"
}

write_summary() {
  local broken_count="$1"
  local list_file="$2"
  local line
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  {
    echo "## Broken README links"
    echo
    if [[ "$broken_count" -eq 0 ]]; then
      echo "No broken HTTP(S) links."
    else
      echo "$broken_count broken HTTP(S) link(s):"
      echo
      while IFS= read -r line; do
        printf '%s\n' "$line"
      done < "$list_file"
    fi
    echo
  } >> "$GITHUB_STEP_SUMMARY"
}

if [[ "${1:-}" == "--check-one" ]]; then
  [[ $# -eq 3 && -n "$2" && -n "$3" ]] || usage
  check_one "$2" "$3"
  exit 0
fi

if [[ "${1:-}" == "--list" ]]; then
  [[ $# -eq 2 && -f "$2" ]] || usage
  extract_urls "$2"
  exit 0
fi

[[ $# -eq 1 && -f "$1" ]] || usage
file="$1"

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 2
fi
if [[ ! "$PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
  echo "LINK_CHECK_PARALLEL must be a positive integer" >&2
  exit 2
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

urls=$(extract_urls "$file") || exit 2

if [[ -z "$urls" ]]; then
  : > "$tmpdir/broken.md"
  write_summary 0 "$tmpdir/broken.md"
  printf 'Checked 0 unique HTTP(S) link(s): 0 ok, 0 inconclusive, 0 broken.\n'
  exit 0
fi

# Background workers must not share this loop's stdin or they consume URLs.
i=0
running=0
while IFS= read -r url || [[ -n "${url:-}" ]]; do
  [[ -n "$url" ]] || continue
  i=$((i + 1))
  # Same shell functions, separate process. Stdin is closed so a worker cannot
  # read the URL list the loop is still consuming.
  ( check_one "$url" "$tmpdir/result-$i" ) </dev/null &
  running=$((running + 1))
  if [[ "$running" -ge "$PARALLEL" ]]; then
    wait -n || true
    running=$((running - 1))
  fi
done <<< "$urls"
wait || true

ok_count=0
inc_count=0
broken_count=0
: > "$tmpdir/broken.md"
: > "$tmpdir/inconclusive.txt"
: > "$tmpdir/stdout.txt"

n=1
while [[ "$n" -le "$i" ]]; do
  result="$tmpdir/result-$n"
  if [[ ! -f "$result" ]]; then
    echo "missing result for link $n" >&2
    exit 2
  fi
  class=
  reason=
  url=
  {
    IFS= read -r class || true
    IFS= read -r reason || true
    IFS= read -r url || true
  } < "$result"
  if [[ -z "$class" || -z "$url" ]]; then
    echo "unreadable result for link $n" >&2
    exit 2
  fi
  case "$class" in
    ok)
      ok_count=$((ok_count + 1))
      printf 'ok\t%s\t%s\n' "$url" "$reason" >> "$tmpdir/stdout.txt"
      ;;
    broken)
      broken_count=$((broken_count + 1))
      printf 'broken\t%s\t%s\n' "$url" "$reason" >> "$tmpdir/stdout.txt"
      printf -- '- %s — %s\n' "\`$url\`" "$reason" >> "$tmpdir/broken.md"
      ;;
    inconclusive)
      inc_count=$((inc_count + 1))
      printf 'inconclusive\t%s\t%s\n' "$url" "$reason" >> "$tmpdir/inconclusive.txt"
      ;;
    *)
      echo "unknown result class for $url" >&2
      exit 2
      ;;
  esac
  n=$((n + 1))
done

cat "$tmpdir/stdout.txt"
printf 'Checked %s unique HTTP(S) link(s): %s ok, %s inconclusive, %s broken.\n' \
  "$i" "$ok_count" "$inc_count" "$broken_count"
if [[ "$inc_count" -gt 0 ]]; then
  cat "$tmpdir/inconclusive.txt" >&2
fi
write_summary "$broken_count" "$tmpdir/broken.md"

if [[ "$broken_count" -gt 0 ]]; then
  exit 1
fi
exit 0
