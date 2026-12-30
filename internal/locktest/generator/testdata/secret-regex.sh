#!/bin/sh
# secret-regex: sec-1
# reproducer: grep -E [A-Z0-9]{20} config/app.yml
set -eu
file='config/app.yml'
pattern='[A-Z0-9]{20}'
if [ -f "$file" ]; then
  status=0
  count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
  if [ "$count" -gt 0 ]; then
    echo 'still present: [A-Z0-9]{20}' >&2
    exit 1
  fi
  flat=$(PATTERN="$pattern" awk '{ l = $0; sub(/\\[[:space:]]*$/, "", l); buf = buf l " " }
END {
  gsub(/[[:space:]]+/, " ", buf); n = 0
  while (length(buf) > 0 && match(buf, ENVIRON["PATTERN"])) {
    if (RLENGTH > 0) { n++; buf = substr(buf, RSTART + RLENGTH) }
    else { buf = substr(buf, RSTART + 1) }
  }
  print n
}' "$file")
  if [ "$flat" -gt 0 ]; then
    echo 'still present: [A-Z0-9]{20} (across lines)' >&2
    exit 1
  fi
  status=0
  here=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
  tree=$(($(LC_ALL=C grep -rhEI --exclude-dir=.git --exclude-dir=.redgreen --exclude-dir=node_modules -- "$pattern" . 2>/dev/null | wc -l)))
  outside=$((tree - here))
  if [ "$outside" -gt 0 ]; then
    echo 'file moved, still present: [A-Z0-9]{20}' >&2
    exit 1
  fi
else
  count=$(($(LC_ALL=C grep -rhEI --exclude-dir=.git --exclude-dir=.redgreen --exclude-dir=node_modules -- "$pattern" . 2>/dev/null | wc -l)))
  if [ "$count" -gt 0 ]; then
    echo 'file moved, still present: [A-Z0-9]{20}' >&2
    exit 1
  fi
fi
echo fixed
