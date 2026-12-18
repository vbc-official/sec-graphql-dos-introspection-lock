#!/usr/bin/env python3
"""Python runner and input validator for sec-graphql-dos-introspection-lock."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "171",
  "slug": "sec-graphql-dos-introspection-lock",
  "title": "Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks",
  "description": "Hardens GraphQL servers against deeply nested query DoS, alias batching attacks, schema introspection leaks, field-level authorization bypasses, and verbose error disclosures.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "GraphQL Server & Schema",
      "detail": "Framework (Apollo, Yoga, Strawberry, etc.) and schema SDL with cyclic/nested types."
    },
    {
      "field": "Client Query Patterns",
      "detail": "Maximum legitimate query depth and pagination page sizes used by frontend/mobile apps."
    },
    {
      "field": "Auth & Tenant Context",
      "detail": "How user/tenant context is injected into GraphQL context and DataLoaders."
    },
    {
      "field": "Public vs. Persisted Queries",
      "detail": "Whether clients can send arbitrary queries or only allowlisted Persisted Queries (APQ/trusted documents)."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Disable Production Introspection and Dev UIs",
      "actions": [
        "Disable `__schema` and `__type` introspection queries and turn off GraphiQL/Sandbox in production environments.",
        "Enable field-suggestion suppression so invalid field errors do not leak schema names ('Did you mean...?')."
      ]
    },
    {
      "stepTitle": "Enforce Query Depth, Alias, and Cost Limits",
      "actions": [
        "Add validation rules capping maximum query depth (e.g., <= 7-10) and maximum alias count (e.g., <= 10-15) to block exponential nesting and alias-based brute forcing.",
        "Assign complexity weights to list/connection fields (multiplying by `first`/`limit`, capped at e.g. 100) and reject queries exceeding the cost budget."
      ]
    },
    {
      "stepTitle": "Restrict Batching and Rate-Limit by Query Cost",
      "actions": [
        "Disable HTTP array batching or cap batch length (e.g., max 5 operations) and apply rate limiting per query cost rather than raw HTTP request count.",
        "Consider Trusted Documents / Persisted Queries so production only executes pre-approved query hashes."
      ]
    },
    {
      "stepTitle": "Harden Field-Level Authorization and DataLoaders",
      "actions": [
        "Enforce role and tenant checks on sensitive fields, mutations, and nested edge resolvers (e.g., `User.email`, `Order.billingAddress`).",
        "Ensure DataLoaders are instantiated per-request and include `tenantId` in cache keys to prevent cross-request data leaks."
      ]
    },
    {
      "stepTitle": "Mask Internal Errors and Test Abuse Cases",
      "actions": [
        "Format production errors to strip stack traces, SQL errors, and internal service hostnames.",
        "Test cyclic depth bombs, 100-alias login mutations, introspection queries, and cross-tenant nested traversal."
      ]
    }
  ],
  "rules": [
    "Depth & Alias Bounds: `maxDepth <= 10`, `maxAliases <= 15`, `maxListLimit <= 100`.",
    "Cost Formula: `QueryCost = sum(fieldWeight * multiplier)` rejected before resolver execution if `QueryCost > maxCost`.",
    "DataLoader Isolation: Instantiate a fresh DataLoader map per HTTP request; never share instances across requests."
  ],
  "pitfalls": [
    "Using query depth limiting alone without alias/cost limits, allowing attackers to repeat an expensive field 500 times at depth 2.",
    "Checking `isAdmin` on a root query while leaving an unguarded path to the same admin object through a nested type.",
    "Sharing a global DataLoader cache across requests, leaking Tenant A records to Tenant B."
  ],
  "checklist": [
    "Production config disabling introspection, GraphiQL, and schema field suggestions.",
    "Validation plugins enforcing depth, alias, pagination, and complexity-cost limits.",
    "Per-request tenant-scoped DataLoaders and field-level authorization directives.",
    "Automated test suite covering depth bombs, alias brute-forcing, and introspection rejection."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def export_markdown_report(payload: Dict[str, Any], out_path: Path) -> None:
    """Write a complete Markdown audit and checklist report to disk."""
    validation = validate_payload(payload)
    sections = [
        render_runbook(payload),
        "",
        "## Readiness Assessment",
        f"- Ready: {validation['ready']}",
        f"- Readiness Score: {validation['readinessPercent']}%",
        f"- Missing Fields: {', '.join(validation['missingFields']) or 'None'}",
        "",
        "## Key Rules & Guardrails",
    ]
    for rule in SKILL_SPEC["rules"]:
        sections.append(f"- {rule}")
    sections.append("")
    sections.append("## Common Pitfalls")
    for pitfall in SKILL_SPEC["pitfalls"]:
        sections.append(f"- {pitfall}")
    out_path.write_text("\n".join(sections) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
