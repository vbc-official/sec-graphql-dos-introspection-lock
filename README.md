# Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks (Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-graphql-dos-introspection-lock` | **License:** MIT

- **EN:** Hardens GraphQL servers against deeply nested query DoS, alias batching attacks, schema introspection leaks, field-level authorization bypasses, and verbose error disclosures.
- **VI:** **Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection** - Gia cố máy chủ GraphQL chống truy vấn lồng sâu gây DoS, tấn công alias batching, rò rỉ schema qua introspection, vượt quyền cấp trường và thông báo lỗi quá chi tiết.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks** (**Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Deploying a public or partner-facing GraphQL API (Apollo, Yoga, Strawberry, Graphene, Hasura, HotChocolate).
- Fixing penetration test findings for unrestricted GraphQL introspection, query depth bombs, or batching brute-force.
- Adding per-field authorization and DataLoader tenant isolation to GraphQL resolvers.

**Sample Prompts (EN / VI):**
- *"Use `sec-graphql-dos-introspection-lock` to execute Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks for my current project."*
- *"Áp dụng skill `sec-graphql-dos-introspection-lock` (Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Bound every incoming GraphQL query by maximum depth, maximum node/alias count, and calculated complexity cost before execution.
- Disable schema introspection and GraphiQL/Playground in production unless explicitly required for authenticated developer portals.
- Enforce authorization at the field/resolver or domain-service layer, never assuming a parent field check protects nested relations.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **GraphQL Server & Schema** | Framework (Apollo, Yoga, Strawberry, etc.) and schema SDL with cyclic/nested types. |
| **Client Query Patterns** | Maximum legitimate query depth and pagination page sizes used by frontend/mobile apps. |
| **Auth & Tenant Context** | How user/tenant context is injected into GraphQL context and DataLoaders. |
| **Public vs. Persisted Queries** | Whether clients can send arbitrary queries or only allowlisted Persisted Queries (APQ/trusted documents). |

**Sample JSON Payload (`input.json`):**
```json
{
  "GraphQL Server & Schema": "<Framework (Apollo, Yoga, Strawberry, etc.) and s>",
  "Client Query Patterns": "<Maximum legitimate query depth and pagination pa>",
  "Auth & Tenant Context": "<How user/tenant context is injected into GraphQL>",
  "Public vs. Persisted Queries": "<Whether clients can send arbitrary queries or on>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Disable Production Introspection and Dev UIs
  - Disable `__schema` and `__type` introspection queries and turn off GraphiQL/Sandbox in production environments.
  - Enable field-suggestion suppression so invalid field errors do not leak schema names ('Did you mean...?').

### Step 2: Enforce Query Depth, Alias, and Cost Limits
  - Add validation rules capping maximum query depth (e.g., <= 7-10) and maximum alias count (e.g., <= 10-15) to block exponential nesting and alias-based brute forcing.
  - Assign complexity weights to list/connection fields (multiplying by `first`/`limit`, capped at e.g. 100) and reject queries exceeding the cost budget.

### Step 3: Restrict Batching and Rate-Limit by Query Cost
  - Disable HTTP array batching or cap batch length (e.g., max 5 operations) and apply rate limiting per query cost rather than raw HTTP request count.
  - Consider Trusted Documents / Persisted Queries so production only executes pre-approved query hashes.

### Step 4: Harden Field-Level Authorization and DataLoaders
  - Enforce role and tenant checks on sensitive fields, mutations, and nested edge resolvers (e.g., `User.email`, `Order.billingAddress`).
  - Ensure DataLoaders are instantiated per-request and include `tenantId` in cache keys to prevent cross-request data leaks.

### Step 5: Mask Internal Errors and Test Abuse Cases
  - Format production errors to strip stack traces, SQL errors, and internal service hostnames.
  - Test cyclic depth bombs, 100-alias login mutations, introspection queries, and cross-tenant nested traversal.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Depth & Alias Bounds: `maxDepth <= 10`, `maxAliases <= 15`, `maxListLimit <= 100`.
- Cost Formula: `QueryCost = sum(fieldWeight * multiplier)` rejected before resolver execution if `QueryCost > maxCost`.
- DataLoader Isolation: Instantiate a fresh DataLoader map per HTTP request; never share instances across requests.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Using query depth limiting alone without alias/cost limits, allowing attackers to repeat an expensive field 500 times at depth 2.
- [!] Checking `isAdmin` on a root query while leaving an unguarded path to the same admin object through a nested type.
- [!] Sharing a global DataLoader cache across requests, leaking Tenant A records to Tenant B.

### Verification Checklist
- [ ] Production config disabling introspection, GraphiQL, and schema field suggestions.
- [ ] Validation plugins enforcing depth, alias, pagination, and complexity-cost limits.
- [ ] Per-request tenant-scoped DataLoaders and field-level authorization directives.
- [ ] Automated test suite covering depth bombs, alias brute-forcing, and introspection rejection.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-graphql-dos-introspection-lock.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-graphql-dos-introspection-lock` (Windows) or `~/.gemini/config/plugins/sec-graphql-dos-introspection-lock` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-graphql-dos-introspection-lock/` into `.agents/skills/sec-graphql-dos-introspection-lock` or `.claude/skills/sec-graphql-dos-introspection-lock`.

### Repository Layout / Cấu trúc tệp
```text
sec-graphql-dos-introspection-lock/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-graphql-dos-introspection-lock/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
