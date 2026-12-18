#!/usr/bin/env bash
# Create the four Refdesk labels in the estate repository. Safe to re-run (--force updates them).
# Usage: ./labels.sh OWNER/REPO
set -euo pipefail

repo="${1:?usage: ./labels.sh OWNER/REPO}"
if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "not an OWNER/REPO: $repo" >&2
  exit 2
fi

gh label create "refdesk:demand" --repo "$repo" --force --color "1d76db" \
  --description "Refdesk demand cluster spec (refdesk spec --create-issue)"
gh label create "refdesk:tier-a" --repo "$repo" --force --color "0e8a16" \
  --description "Tier A: spec-check may let the factory implement it"
gh label create "refdesk:tier-b" --repo "$repo" --force --color "d93f0b" \
  --description "Tier B: a human plans and implements it"
gh label create "refdesk:factory-ready" --repo "$repo" --force --color "5319e7" \
  --description "A maintainer approved this Tier A spec for the factory"
