# Tester guide
**Scope:** only this app, in a local/lab instance, with instructor permission. No denial-of-service at scale.
**Setup:** `python app.py` then http://127.0.0.1:5000. Register two accounts (e.g. `alice`, `bobby`) to test cross-user access.
**Attack areas (OWASP Top 10 / ASVS L1):** authentication and lockout, session handling (cookies, logout, idle timeout, password change),
injection (every field and query parameter), XSS, access control on every `/notes/<id>/...` route and export, CSRF on every POST,
input limits and unexpected fields, error pages, response headers, user enumeration, account deletion.
**Tools:** Burp Suite Community, OWASP ZAP, browser DevTools.
**Report:** per finding give title, severity (Low/Medium/High), steps, evidence (request/response), impact, suggested fix.
