#!/usr/bin/env bash
# Populates a GitHub Project (v2) board from project_board_schema.json using
# the GitHub CLI. Requires `gh auth login` and the `gh project` extension
# (bundled with gh >= 2.30). Run from the repo root after the repo exists
# on GitHub.
#
# Usage: OWNER=Mangesh-Bhattacharya REPO=ai-security-telemetry-pipeline ./scripts/create_project_board.sh

set -euo pipefail

OWNER="${OWNER:?Set OWNER to your GitHub username or org}"
REPO="${REPO:?Set REPO to the repository name}"
SCHEMA_FILE="$(dirname "$0")/../project_board_schema.json"

if ! command -v gh >/dev/null 2>&1; then
  echo "GitHub CLI (gh) is required. Install from https://cli.github.com/" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to parse ${SCHEMA_FILE}." >&2
  exit 1
fi

TITLE=$(jq -r '.project_title' "$SCHEMA_FILE")

echo "Creating project '${TITLE}' for ${OWNER}..."
PROJECT_NUMBER=$(gh project create --owner "$OWNER" --title "$TITLE" --format json | jq -r '.number')
echo "Created project #${PROJECT_NUMBER}"

# Status field already ships with Backlog/In Progress/Done on new projects;
# we only need to add items and set their status.
jq -c '.epics[].stories[]' "$SCHEMA_FILE" | while read -r story; do
  ITEM_TITLE=$(echo "$story" | jq -r '.title')
  COLUMN=$(echo "$story" | jq -r '.column')

  echo "Adding: ${ITEM_TITLE} -> ${COLUMN}"
  ITEM_URL=$(gh project item-create "$PROJECT_NUMBER" --owner "$OWNER" --title "$ITEM_TITLE" --format json | jq -r '.url')

  # Move the item into the right status column. `gh project item-edit`
  # requires the field/option IDs, which differ per project instance, so we
  # look them up here rather than hardcoding them.
  FIELD_ID=$(gh project field-list "$PROJECT_NUMBER" --owner "$OWNER" --format json \
    | jq -r '.fields[] | select(.name=="Status") | .id')
  OPTION_ID=$(gh project field-list "$PROJECT_NUMBER" --owner "$OWNER" --format json \
    | jq -r --arg col "$COLUMN" '.fields[] | select(.name=="Status") | .options[] | select(.name==$col) | .id')
  ITEM_ID=$(gh project item-list "$PROJECT_NUMBER" --owner "$OWNER" --format json \
    | jq -r --arg url "$ITEM_URL" '.items[] | select(.content.url==$url) | .id')

  if [[ -n "$FIELD_ID" && -n "$OPTION_ID" && -n "$ITEM_ID" ]]; then
    gh project item-edit --project-id "$PROJECT_NUMBER" --id "$ITEM_ID" \
      --field-id "$FIELD_ID" --single-select-option-id "$OPTION_ID" >/dev/null
  fi
done

echo "Done. View the board: gh project view ${PROJECT_NUMBER} --owner ${OWNER} --web"
