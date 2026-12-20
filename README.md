# Secure Notes v2
Flask + SQLite notes app built to resist a tester team. Controls are tagged `[C1]`-`[C15]` in `app.py`. **Local/lab use only.**

## Run
    pip install -r requirements.txt
    python app.py                      # http://127.0.0.1:5000 (temporary key, http cookies allowed)

## Test and scan
    pip install -r requirements-dev.txt
    python -m unittest discover -s tests -v
    bandit -r app.py wsgi.py
    pip-audit -r requirements.txt

## Deploy (Docker)
    cp .env.example .env     # set SECRET_KEY, keep SESSION_COOKIE_SECURE=1
    docker compose up -d --build
Put it behind an HTTPS reverse proxy (Caddy/nginx) and set `TRUSTED_PROXY=1` only if exactly one proxy sits in front,
so the per-IP lockout sees the real client IP.
