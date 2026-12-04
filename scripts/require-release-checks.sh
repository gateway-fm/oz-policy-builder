#!/usr/bin/env bash
# Release checks run via workflow_dispatch on the exact tree, outside a synthetic PR merge.
set -euo pipefail
revision=$(git rev-parse --verify 'HEAD^{commit}')
for workflow in ci.yml nightly-live.yml mutation.yml; do
    # Select the latest dispatch before evaluating its status. An older success must
    # not authorize a release after a more recent failed or still-running dispatch.
    latest=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow "$workflow" --event workflow_dispatch \
        --commit "$revision" --limit 1 --json headSha,status,conclusion,databaseId)
    if ! jq -e --arg revision "$revision" '.[0] | .headSha == $revision and .status == "completed" and .conclusion == "success"' \
        <<<"$latest" >/dev/null; then
        echo "::error::$workflow needs a successful latest dispatch on $revision before release"
        exit 1
    fi
    echo "$workflow passed on $revision in run $(jq -r '.[0].databaseId' <<<"$latest")"
done
