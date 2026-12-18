---
name: sec-graphql-dos-introspection-lock
description: >-
  Use when: Deploying a public or partner-facing GraphQL API (Apollo, Yoga, Strawberry, Graphene, Hasura, HotChocolate). Hardens GraphQL servers against deeply nested query DoS, alias batching attacks, schema introspection leaks, field-level authorization bypasses, and verbose error disclosures. Produces: Production config disabling introspection, GraphiQL, and schema field suggestions. | Kích hoạt khi cần: Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection - Gia cố máy chủ GraphQL chống truy vấn lồng sâu gây DoS, tấn công alias batching, rò rỉ schema qua introspection, vượt quyền cấp trường và thông báo lỗi quá chi tiết..
---

# Securing GraphQL APIs Against Depth/Cost DoS and Introspection Leaks (Bảo mật GraphQL API chống DoS độ sâu và lộ Introspection)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-graphql-dos-introspection-lock`
> **VI Summary:** Gia cố máy chủ GraphQL chống truy vấn lồng sâu gây DoS, tấn công alias batching, rò rỉ schema qua introspection, vượt quyền cấp trường và thông báo lỗi quá chi tiết.

## 1. When to Use / Khi nào kích hoạt
- Deploying a public or partner-facing GraphQL API (Apollo, Yoga, Strawberry, Graphene, Hasura, HotChocolate).
- Fixing penetration test findings for unrestricted GraphQL introspection, query depth bombs, or batching brute-force.
- Adding per-field authorization and DataLoader tenant isolation to GraphQL resolvers.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Bound every incoming GraphQL query by maximum depth, maximum node/alias count, and calculated complexity cost before execution.
- Disable schema introspection and GraphiQL/Playground in production unless explicitly required for authenticated developer portals.
- Enforce authorization at the field/resolver or domain-service layer, never assuming a parent field check protects nested relations.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **GraphQL Server & Schema** | Framework (Apollo, Yoga, Strawberry, etc.) and schema SDL with cyclic/nested types. |
| **Client Query Patterns** | Maximum legitimate query depth and pagination page sizes used by frontend/mobile apps. |
| **Auth & Tenant Context** | How user/tenant context is injected into GraphQL context and DataLoaders. |
| **Public vs. Persisted Queries** | Whether clients can send arbitrary queries or only allowlisted Persisted Queries (APQ/trusted documents). |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Depth & Alias Bounds: `maxDepth <= 10`, `maxAliases <= 15`, `maxListLimit <= 100`.
- Cost Formula: `QueryCost = sum(fieldWeight * multiplier)` rejected before resolver execution if `QueryCost > maxCost`.
- DataLoader Isolation: Instantiate a fresh DataLoader map per HTTP request; never share instances across requests.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Using query depth limiting alone without alias/cost limits, allowing attackers to repeat an expensive field 500 times at depth 2.
- [!] Checking `isAdmin` on a root query while leaving an unguarded path to the same admin object through a nested type.
- [!] Sharing a global DataLoader cache across requests, leaking Tenant A records to Tenant B.

### Verification Checklist
- [ ] Production config disabling introspection, GraphiQL, and schema field suggestions.
- [ ] Validation plugins enforcing depth, alias, pagination, and complexity-cost limits.
- [ ] Per-request tenant-scoped DataLoaders and field-level authorization directives.
- [ ] Automated test suite covering depth bombs, alias brute-forcing, and introspection rejection.
