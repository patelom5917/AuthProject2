# Auth Service (FastAPI) — Permission-Level PBAC

Features:
- Email/password registration with verification + resend
- Google SSO
- Access + refresh JWTs
- Refresh token revocation
- Permission-based authorization with numeric levels (higher level can access lower-level routes)
- Password reset (single-use token)
- Account lockout on repeated failed logins
- Docker + Postgres example

Run:
1. Copy `.env.example` -> `.env` and update secrets.
2. Start with docker-compose: `docker-compose up --build`
3. Or run locally:


Security notes (production):
- Serve over HTTPS
- Use real email provider (SES/SendGrid) and send emails asynchronously (Celery/RQ)
- Use proper rate-limiting (e.g., Redis-based)
- Use strong random secrets and rotate them
- Consider storing hashed refresh token identifiers instead of full token
- Add logging, monitoring, and alerting
