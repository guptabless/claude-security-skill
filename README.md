# Claude Security Skills 

A comprehensive security review framework for conducting automated static application security testing (SAST) and generating professional penetration testing reports using Claude Code.

---

## Overview

This toolkit provides **4 standalone Claude Code skills** for security professionals. Use them independently based on your needs:

| Skill | Purpose | Use When |
|-------|---------|----------|
| **code-review-typescript** | Automated security code review for TypeScript/JavaScript | Reviewing Node.js, Express, Next.js, NestJS applications |
| **code-review-python** | Automated security code review for Python codebases | Reviewing Django, Flask, FastAPI, SQLAlchemy applications |
| **code-review-graphql** | Specialized GraphQL schema & resolver security review | Auditing GraphQL APIs for DoS, auth bypass, introspection leaks |
| **pentest-report** | Convert raw findings into structured penetration testing reports | Formatting security assessment results for stakeholders |

---

## Quick Start

### Installation

Copy the `.claude/` directory to your project:

```bash
# Option 1: Copy entire .claude directory (recommended)
cp -r .claude/ your-project/.claude/

# Option 2: Copy individual skill directories
cp -r .claude/skills/code-review-typescript your-project/.claude/skills/
cp -r .claude/skills/code-review-python your-project/.claude/skills/
cp -r .claude/skills/code-review-graphql your-project/.claude/skills/
cp -r .claude/skills/pentest-report your-project/.claude/skills/

# Copy remediation references
cp -r .claude/references/ your-project/.claude/
```

Also copy the workspace guidelines file:
```bash
cp CLAUDE.md your-project/
```

### Usage Examples

**Review TypeScript code for security issues:**
```
claude "Review src/api/auth.ts using code-review-typescript"
```

**Review Python code for security issues:**
```
claude "Review src/api/auth.py using code-review-python"
```

**Audit GraphQL schema:**
```
claude "Review src/graphql/schema.ts using code-review-graphql"
```

**Generate pentest report from findings:**
```
/pentest-report
```

---

## Directory Structure

```text
.
├── CLAUDE.md                                  # Workspace guidelines
├── README.md
├── .gitignore
├── .claude/
│   ├── skills/
│   │   ├── code-review-typescript/
│   │   │   └── SKILL.md                       # OWASP Top 10, secrets, cryptography, ReDoS
│   │   ├── code-review-python/
│   │   │   └── SKILL.md                       # SQL injection, deserialization, CSRF, IDOR
│   │   ├── code-review-graphql/
│   │   │   └── SKILL.md                       # Query complexity, N+1 attacks, auth bypass
│   │   └── pentest-report/
│   │       └── SKILL.md                       # CVSS scoring, tier-based reporting
│   └── references/
│       ├── ts-remediation-examples.md         # TypeScript secure patterns
│       ├── python-remediation-examples.md     # Python secure patterns
│       └── graphql-remediation-examples.md    # GraphQL secure patterns
```

---

## What Each Skill Does

### code-review-typescript

**Coverage:**
- Hardcoded secrets & API keys
- Insecure cryptography (MD5, SHA1, Math.random)
- Type-safety escapes (any, as, @ts-ignore)
- Prototype pollution & mass assignment
- ReDoS (regex denial of service)
- SQL/NoSQL injection
- IDOR & broken authorization
- SSRF, file uploads, rate limiting
- CORS & cookie security
- Next.js SSR leaks

**Output:** Structured findings with OWASP categories, CWE references, severity levels, and links to remediation examples.

---

### code-review-python

**Coverage:**
- Hardcoded secrets & API keys
- Insecure cryptography (MD5, SHA1, random module)
- Unsafe deserialization (pickle, yaml.load)
- SQL injection & NoSQL injection
- Command injection (os.system, subprocess shell=True)
- Path traversal in file operations
- Dynamic code execution (eval, exec)
- CSRF token validation (Flask-WTF, Django)
- Authentication & authorization checks
- IDOR & broken object-level authorization
- SSRF & unsafe URL fetching
- Rate limiting on sensitive endpoints

**Output:** Structured findings with OWASP categories, CWE references, severity levels, and links to Python-specific remediation examples.

---

### code-review-graphql

**Coverage:**
- Query depth & complexity attacks
- N+1 resolver performance exhaustion
- Query batching DoS
- Field-level authorization bypasses
- IDOR in GraphQL arguments
- Schema introspection in production
- Field suggestion enumeration
- Error sanitization & info disclosure

**Output:** GraphQL-specific findings mapped to resource exhaustion, authorization, and info disclosure categories.

---

### pentest-report

**Workflow:**

1. **TIER 1 (Standard)** - 6-section report for all findings
   - Vulnerability overview
   - Technical description
   - Step-by-step reproduction
   - Proof of concept
   - Business impact
   - Remediation steps

2. **TIER 2 (Enterprise)** - Expands for CVSS ≥ 7.0 or deep-dive requests
   - Detailed business/compliance impact
   - Code-level fix examples
   - Verification checklist
   - Related findings & chaining
   - Timeline & status tracking

**Safeguards:**
- False positive checkpoint before report generation
- Environment context validation (Production/Staging)
- CVSS scoring guidance
- Authentication context specification

---


## Requirements

- Claude Code (latest version)
- Basic security/development knowledge
- Project codebase to review

---
