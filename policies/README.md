# SecureGate Security Policies

The primary policy is `security.rego`.

`security.rego` uses OPA-compatible Rego to:

- block open Critical findings;
- block new Critical regressions;
- require approval for open High findings;
- require approval for incomplete CVSS/EPSS enrichment;
- require approval for new High regressions; and
- warn on open Medium findings.

The backend never replaces policy execution with Python policy logic. If OPA or
Conftest is unavailable, policy evaluation returns `EVALUATION_UNAVAILABLE`
and the release decision engine does not allow release.

Example validation commands:

```bash
opa fmt -w policies/security.rego
opa check policies
opa test policies policies/tests
conftest verify --policy policies
```
