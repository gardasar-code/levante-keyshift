#!/usr/bin/env bash
# Starts the macOS tests of a CI run again when GitHub had no runner for them. The check is required, and without it a pull
# request cannot be merged. A failed test or a run that somebody canceled is never repeated.
# Needs gh with GH_TOKEN and GH_REPO. DRY_RUN=1 only prints the decision.
# Usage: build/rerun-macos.sh <run id>
set -euo pipefail

run_id="${1:?specify the id of the run}"
max_attempts=4 # The first one and three repeats.

IFS=$'\t' read -r workflow attempt event branch < <(
  gh api "repos/$GH_REPO/actions/runs/$run_id" --jq '[.workflow_id, .run_attempt, .event, .head_branch] | @tsv')

job=$(gh api "repos/$GH_REPO/actions/runs/$run_id/jobs?per_page=100" \
  --jq '.jobs[] | select(.name == "Fast tests (macos-latest)" and .conclusion == "cancelled" and (.steps | length) == 0) | .id')
if [[ -z "$job" ]]; then
  echo "The macOS tests got a runner or were not needed."
  exit 0
fi

# Jobs that a newer commit or a person canceled have another message here.
if ! gh api "repos/$GH_REPO/check-runs/$job/annotations" --jq '.[].message' | grep -q 'was not acquired by Runner'; then
  echo "The macOS tests were canceled, not left without a runner."
  exit 0
fi

# A repeat of an outdated run of a pull request would cancel the current one: they share the concurrency group. On main every run
# has its own group and checks its own push.
if [[ "$event" == pull_request ]]; then
  latest=$(gh api --method GET "repos/$GH_REPO/actions/workflows/$workflow/runs" -f branch="$branch" -f event="$event" -f per_page=1 \
    --jq '.workflow_runs[0].id')
  if [[ "$latest" != "$run_id" ]]; then
    echo "There is a newer run: $latest."
    exit 0
  fi
fi

if ((attempt >= max_attempts)); then
  echo "::warning::No macOS runner in $attempt attempts. Start the job again later: gh run rerun $run_id --failed"
  exit 0
fi

echo "No macOS runner in attempt $attempt, starting the job again."
[[ -n "${DRY_RUN:-}" ]] || gh api --silent --method POST "repos/$GH_REPO/actions/jobs/$job/rerun"
