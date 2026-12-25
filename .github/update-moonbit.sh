#!/usr/bin/env bash
# Run from a checkout with gh authenticated as a repository maintainer.
set -euo pipefail
repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
base=$(gh repo view --json defaultBranchRef --jq .defaultBranchRef.name)
before=$(gh run list --workflow update-moonbit.yml --limit 1 --json databaseId --jq '.[0].databaseId // 0')
gh workflow run update-moonbit.yml --ref "$base" -f local_pr=true
actor=$(gh api user --jq .login)
for i in {1..30}; do
  id=$(gh run list --workflow update-moonbit.yml --event workflow_dispatch --branch "$base" --user "$actor" --limit 1 --json databaseId --jq '.[0].databaseId // 0')
  if (( id > before )); then break; fi
  sleep 3
done
(( id > before )) || { echo "Workflow not found" >&2; exit 1; }
gh run watch "$id" --exit-status
branch=$(gh run view "$id" --log | sed -n 's/.*MOONBIT_UPDATE_BRANCH=\(ci\/moonbit-[0-9a-z.+-]*\)$/\1/p' | tail -1)
if [[ -z "$branch" ]]; then
  echo "No new branch. Check the workflow summary for the current version or an existing PR."
  exit 0
fi
[[ "$branch" =~ ^ci/moonbit-[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?\+[a-f0-9]+$ ]]
gh pr create -R "$repo" --head "$branch" --base "$base" --title "ci: test MoonBit ${branch#ci/moonbit-}" --body "Check the proposed compiler version on all targets before merging."
