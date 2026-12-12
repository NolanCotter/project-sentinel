#!/bin/bash
# update_blocklists.sh - Download and update community blocklists for Project Sentinel
# Usage: ./update_blocklists.sh

BLOCKLIST_DIR="$(dirname "$0")/blocklists"
COMMUNITY_LISTS=(
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    "https://adaway.org/hosts.txt"
    "https://someonewhocares.org/hosts/hosts"
)

mkdir -p "$BLOCKLIST_DIR"

for i in "${!COMMUNITY_LISTS[@]}"; do
    url="${COMMUNITY_LISTS[$i]}"
    fname="community-$i.hosts"
    echo "Fetching $url ..."
    curl -fsSL "$url" -o "$BLOCKLIST_DIR/$fname.tmp" && mv "$BLOCKLIST_DIR/$fname.tmp" "$BLOCKLIST_DIR/$fname" || exit 1
done

echo "Blocklists updated in $BLOCKLIST_DIR."
