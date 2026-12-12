# Architecture

A modular monolith: static frontend served by FastAPI; API routers; SQLite persistence; ML feature extraction and inference modules.

## Scan flow
1. Authenticated user submits a URL string.
2. API validates syntax without fetching the target.
3. Shared feature extraction creates ordered model inputs.
4. The trained sklearn pipeline predicts a class and score.
5. The scan is stored against the authenticated user.
6. The result is returned to the browser.

Do not fetch user-provided URLs in the backend. Future live inspection needs an isolated scanning environment and SSRF controls.
