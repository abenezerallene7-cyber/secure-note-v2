| # | Control | Status | Evidence |
|---|---|---|---|
| C1 | Password hashing | Done | test_c1 |
| C2 | Parameterized SQL | Done | test_c2, bandit |
| C3 | Output escaping | Done | test_c3 |
| C4 | Session security | Done | test_c4_* (4 tests) |
| C5 | Access control / anti-IDOR | Done | test_c5 |
| C6 | Input validation | Done | test_c6, pagination test |
| C7 | Generic errors, key required | Done | test_c7 |
| C8 | Brute-force defence | Done | test_c8 |
| C9 | CSRF | Done | test_c9 |
| C10 | Security headers | Done | test_c10 |
| C11 | Password policy | Done | test_c11 |
| C12 | Audit log | Done | test_c12 |
| C13 | ProxyFix when trusted | Done | Config only, not unit-tested |
| C14 | Lockout-abuse mitigation | Documented trade-off | SECURITY.md |
| C15 | Deployment hardening | Done | Dockerfile, compose (not built here) |
