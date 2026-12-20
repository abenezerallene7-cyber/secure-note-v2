# Security notes
| Control | Implementation | Attack stopped |
|---|---|---|
| C1 | werkzeug scrypt hashes | Plaintext exposure after DB leak |
| C2 | `?` placeholders only (search uses one fixed query) | SQL injection |
| C3 | Jinja autoescape, no `|safe`, no inline JS/CSS | Stored/reflected XSS |
| C4 | HttpOnly/Secure/SameSite, 1h absolute + 15min idle, `session.clear()`, `session_version` | Cookie theft, fixation, stolen-session reuse |
| C5 | `WHERE id=? AND user_id=?`, 404 for foreign and missing | IDOR |
| C6 | Regex, length limits, `MAX_CONTENT_LENGTH`, unexpected fields rejected, page 1-10000 | Malformed input, mass assignment, DoS |
| C7 | Generic error page, debug off, key required | Information leakage |
| C8 | 5 failures -> lockout per username and per IP, backoff 30s..15min, dummy hash | Brute force, user enumeration, timing |
| C9 | Per-session CSRF token on all POSTs; logout/delete/pin/export are POST | CSRF |
| C10 | CSP `default-src 'none'`, XFO, nosniff, Referrer/Permissions/COOP, no-store, HSTS | Clickjacking, sniffing, caching, XSS impact |
| C11 | Common-password list, no username inside password | Weak credentials |
| C12 | Structured audit log, `repr()`-escaped values, no secrets | Undetected attacks, log injection |
| C13 | ProxyFix(x_for=1) only if `TRUSTED_PROXY=1` | Spoofed `X-Forwarded-For` bypassing lockout |
| C14 | Documented trade-off (below) | Lockout abuse |
| C15 | Non-root, read-only FS, cap_drop ALL, secrets via `.env` | Container breakout, secret leakage |

## Threat model
Assets: notes, credentials, sessions. Attackers: anonymous internet user, other logged-in user. Trust boundary: browser <-> app (all input untrusted); proxy <-> app.

## Known limitations
- **C14:** an attacker can lock a victim's username by failing logins (max 15 min, backoff). Accepted trade-off; the IP lock is independent. Mitigation to add: CAPTCHA or a delay-only throttle per username.
- Rate-limit state is in SQLite (single instance only); use Redis for multiple instances.
- No 2FA, email verification or password reset.
- Account registration is open; usernames can be probed through the "could not create account" path timing/response only weakly.
- SQLite file is not encrypted at rest.
