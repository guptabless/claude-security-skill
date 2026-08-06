# Claude Security Skills — Workspace Guidelines

Integrated security review and penetration testing reporting framework for Claude Code. Use these skills to conduct **automated static code analysis (SAST)** and generate **professional penetration testing reports** for TypeScript, Node.js, Python, and GraphQL applications.

---

## Available Skills

### 1. code-review-typescript
Conducts automated security code review for TypeScript/JavaScript codebases covering OWASP Top 10, secrets, cryptography, ReDoS, type-safety escapes, and architectural flaws.

- **Frameworks:** Express, Fastify, NestJS, Next.js, React
- **Coverage:** Secrets, injection, auth bypass, IDOR, SSRF, file uploads, rate limiting, CORS, cryptography
- **Reference:** `.claude/references/ts-remediation-examples.md` (secure coding patterns)

### 2. code-review-graphql
Conducts security code review on GraphQL schemas, resolvers, and APIs targeting query complexity, N+1 performance exhaustion, authorization bypasses, and introspection leaks.

- **Frameworks:** Apollo Server, GraphQL Yoga, Relay, TypeGraphQL
- **Coverage:** Query DoS, N+1 attacks, field-level auth bypass, IDOR, introspection, error sanitization
- **Reference:** `.claude/references/graphql-remediation-examples.md` (secure GraphQL patterns)

### 3. code-review-python
Conducts security code review on Python code bases (Django, Flask, FastAPI, Pyramid) covering OWASP Top 10, secrets, cryptography, SQL injection, unsafe deserialization, and architectural security issues.

- **Frameworks:** Django, Flask, FastAPI, Pyramid, SQLAlchemy, Celery
- **Coverage:** Secrets, SQL injection, command injection, deserialization flaws, CSRF, IDOR, path traversal, rate limiting, cryptography
- **Reference:** `.claude/references/python-remediation-examples.md` (secure Python patterns)

### 4. pentest-report
Converts raw security findings, scan logs, and exploitation notes into structured, executive-ready penetration testing reports with CVSS scoring, tiered detail levels, and actionable remediation steps.

- **Workflow:** TIER 1 (standard 6-section report) → TIER 2 (expanded detail for High/Critical findings)
- **Safeguards:** False positive checkpoint, environment context validation, CVSS scoring guidance

---

## Execution Workflow

When performing a security assessment:

1. **Identify scope:** Target file(s), framework, and deployment context (TypeScript/Node.js/Python/GraphQL).
2. **Run code-review-typescript:** `claude "Review src/api/auth.ts using code-review-typescript"`
3. **Run code-review-python (if applicable):** `claude "Review src/api/auth.py using code-review-python"`
4. **Run code-review-graphql (if applicable):** `claude "Review src/graphql/schema.ts using code-review-graphql"`
5. **Validate findings:** Cross-reference with remediation patterns in `.claude/references/`.
6. **Generate pentest report:** Use `/pentest-report` to format findings into a professional report.

---

## Reference Files

All remediation patterns are centralized in `.claude/references/`:

- **ts-remediation-examples.md** — Secure TypeScript patterns: input validation, safe regex, SQL injection prevention, XSS protection, IDOR fixes, SSRF allowlists, file uploads, rate limiting.
- **python-remediation-examples.md** — Secure Python patterns: input validation (Pydantic/Marshmallow), SQL injection prevention, unsafe deserialization, command injection, path traversal, cryptography, CSRF protection, IDOR fixes, SSRF prevention, rate limiting.
- **graphql-remediation-examples.md** — Secure GraphQL patterns: query depth/token limiting, N+1 batching with DataLoader, field-level auth, complexity analysis, error masking.

When recommending fixes, always reference these patterns and cite the specific example that applies.

---

## Key Principles

### Security Assessment Approach
1. **Runtime Validation First** — Compile-time type systems (TypeScript types, Python type hints) don't prevent runtime exploits; flag missing runtime validation using schema validators (TypeScript: Zod/Yup/Valibot; Python: Pydantic/Marshmallow).
2. **Framework Context Matters** — Same pattern may be safe in one framework but dangerous in another.
3. **OWASP Mapping** — All findings must map to OWASP Top 10 and include CWE references.
4. **Confidence Labeling** — Static analysis can't always confirm runtime exploitability from code alone. Label every finding **Confirmed** (verified exploitable), **Likely** (strong indicators, runtime confirmation would remove doubt), or **Needs Verification** (pattern-matched, requires manual review) — never present a Likely/Needs Verification finding as if it were Confirmed.
5. **Actionable Remediation** — Every finding includes specific line numbers, vulnerable code, and link to secure pattern.
6. **CVSS Consistency** — Severity labels must align with CVSS v3.1 scoring; provide justification for score.

### Security Testing Methodology
1. **Verify & Prove First** — Never assume a vulnerability exists based on code patterns alone. Consistently reproduce the issue before reporting. If you cannot reliably trigger it, verify further.
2. **Work Incrementally** — Test one hypothesis, finding, or code modification at a time. Bundling multiple changes masks root causes and hides secondary vulnerabilities.
3. **Address Root Causes, Not Symptoms** — Do not suggest superficial workarounds or temporary patches. Security flaws must be remediated at their source to prevent deeper issues.
4. **Demand Precision** — Investigate thoroughly before declaring a finding real or a fix complete. Assume nothing, verify cause-and-effect, and eliminate false positives.

---

## Severity Levels

| Level | CVSS Range | Examples |
|-------|-----------|----------|
| **Critical** | 9.0–10.0 | RCE, auth bypass, data exfiltration |
| **High** | 7.0–8.9 | SQL injection, stored XSS, privilege escalation |
| **Medium** | 4.0–6.9 | Reflected XSS, weak crypto, info disclosure |
| **Low** | 0.1–3.9 | Missing security headers, weak randomness |
| **Info** | N/A | Best practice violations, outdated dependencies |

---

## Directory Structure

```
.
├── CLAUDE.md                                  # This file: workspace guidelines
├── README.md                                  # User-facing project overview
├── .claude/
│   ├── skills/
│   │   ├── code-review-typescript/
│   │   │   └── SKILL.md                       # TypeScript/Node.js SAST skill
│   │   ├── code-review-python/
│   │   │   └── SKILL.md                       # Python security review skill
│   │   ├── code-review-graphql/
│   │   │   └── SKILL.md                       # GraphQL security review skill
│   │   └── pentest-report/
│   │       └── SKILL.md                       # Report generation skill
│   └── references/
│       ├── ts-remediation-examples.md         # TypeScript secure patterns
│       ├── python-remediation-examples.md     # Python secure patterns
│       └── graphql-remediation-examples.md    # GraphQL secure patterns
```

---

## Output Consistency

All skills use standardized output structure:

```
### [SEVERITY: <Level>] <Vulnerability Name>

- **Confidence:** <Confirmed / Likely / Needs Verification>
- **OWASP Category:** <Category>
- **CWE / Compliance:** <CWE reference>
- **File / Location:** `<file>:<line>`
- **Description & Impact:** <Technical explanation>
- **Vulnerable Code:** <Code snippet>
- **Exploitation Path:** <Step-by-step exploitation>
- **Remediation:** <Fix + reference to remediation file>
- **Severity Justification:** <CVSS factors>
```

---

## Customization

To customize for your project:
- Update severity thresholds in individual skill files if your risk tolerance differs.
- Add project-specific OWASP categories or compliance requirements.
- Extend remediation examples if you have org-specific secure patterns.

---

**This is an integrated toolkit. Use skills independently or chain them in your security workflow — they're built to work alone or together.**
