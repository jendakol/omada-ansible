#!/bin/bash
# This repository is public: fail on data that looks like it came from somebody's real network.
# Own strings (domain, names, ...) go one regex per line into the untracked tests/.personal-patterns.
# Only the working tree is scanned, not the git history.
set -euo pipefail

cd "$(dirname "$0")/.."

# MAC address, e-mail, controller object id (24 or 32 hex), private key
GENERIC='([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b([0-9a-f]{24}|[0-9a-f]{32})\b|BEGIN [A-Z ]*PRIVATE KEY'
# Placeholders: documentation MACs, example.* addresses, ids made of zeros
PLACEHOLDER='^(([Aa]{2}[:-][Bb]{2}[:-][Cc]{2}[:-][Dd]{2}[:-][Ee]{2}|11[:-]22[:-]33[:-]44[:-]55|00[:-]00[:-]5[Ee][:-]00[:-]53)[:-][0-9A-Fa-f]{2}|.*@(.*\.)?example(\.[a-z]+)?|0{16,}[0-9a-f]*)$'

scan() { git grep --untracked -I -n "$@" -- . || [ $? -eq 1 ]; }

found=$(scan -o -E "$GENERIC" | while IFS=: read -r file line match; do
    [[ $match =~ $PLACEHOLDER ]] || echo "$file:$line"
done | sort -u)

if [ -s tests/.personal-patterns ]; then
    own=$(scan -i -E -f tests/.personal-patterns | cut -d: -f1,2)
    found=$(printf '%s\n%s' "$found" "$own" | sed '/^$/d' | sort -u)
fi

if [ -n "$found" ]; then
    echo "Possible personal data (values not printed):"
    echo "$found"
    exit 1
fi
echo "no personal data found"
