#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
