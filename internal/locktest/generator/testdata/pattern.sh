#!/bin/sh
# pattern: pat-1
# reproducer: grep -E fmt.Sprintf internal/db/query.go
set -eu
file='internal/db/query.go'
pattern='fmt\.Sprintf'
if [ -f "$file" ]; then
  status=0
  count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
  if [ "$count" -gt 0 ]; then
    echo 'construct still present: fmt\.Sprintf' >&2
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
    echo 'construct still present: fmt\.Sprintf (across lines)' >&2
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
    echo 'file moved, construct still present: fmt\.Sprintf' >&2
    exit 1
  fi
else
  count=$(($(LC_ALL=C grep -rhEI --exclude-dir=.git --exclude-dir=.redgreen --exclude-dir=node_modules -- "$pattern" . 2>/dev/null | wc -l)))
  if [ "$count" -gt 0 ]; then
    echo 'file moved, construct still present: fmt\.Sprintf' >&2
    exit 1
  fi
fi
echo fixed
