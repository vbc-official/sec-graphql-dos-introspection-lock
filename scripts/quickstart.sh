#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="171"
SKILL_SLUG="sec-graphql-dos-introspection-lock"
REPO_URL="https://github.com/vbc-official/sec-graphql-dos-introspection-lock.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "GraphQL Server & Schema" "Framework (Apollo, Yoga, Strawberry, etc.) and schema SDL with cyclic/nested types."
  printf '  - %s: %s\n' "Client Query Patterns" "Maximum legitimate query depth and pagination page sizes used by frontend/mobile apps."
  printf '  - %s: %s\n' "Auth & Tenant Context" "How user/tenant context is injected into GraphQL context and DataLoaders."
  printf '  - %s: %s\n' "Public vs. Persisted Queries" "Whether clients can send arbitrary queries or only allowlisted Persisted Queries (APQ/trusted documents)."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Production config disabling introspection, GraphiQL, and schema field suggestions."
  printf '%s\n' "2. [ ] Validation plugins enforcing depth, alias, pagination, and complexity-cost limits."
  printf '%s\n' "3. [ ] Per-request tenant-scoped DataLoaders and field-level authorization directives."
  printf '%s\n' "4. [ ] Automated test suite covering depth bombs, alias brute-forcing, and introspection rejection."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
