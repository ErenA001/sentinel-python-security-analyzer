# GitHub publication record — Sentinel v0.8.2

Repository: https://github.com/ErenA001/sentinel-python-security-analyzer
Branch: `main`
Version: `0.8.2`
Release tag: `v0.8.2`
Publication date: 10 December 2026

The v0.8.2 application update has been pushed to the existing GitHub repository. This project continues the existing repository history; it is not a new repository.

## Release verification

- Python test suite: **135 passed**.
- Frontend Node test suite: **11 passed**.
- Vite production build: **successful**.
- `npm ci` reported **0 vulnerabilities**.
- Synthetic regression evaluation: **80 hand-labeled samples** across eight custom rules. Results on this small set are not a real-world detection-accuracy benchmark.
- NVIDIA live API behavior was not verified with a real user-owned key. Live requests require the user's own `NVIDIA_API_KEY` and explicit consent.
- These are local verification results, not a hosted CI result.

## Security handoff

- Never commit `.env`, API keys, tokens, or credentials.
- The repository should contain `.env.example`, not a populated `.env` file.
- `.env` is ignored by Git. Confirm with `git check-ignore -v .env` before working with local credentials.
- The Flask development server is for local development and demonstration. Do not expose it publicly as a production service without authentication, CSRF protections, and production-grade rate limiting.
- Submitted Python source is analyzed, not imported or executed by the analyzer.

## Future update workflow

1. Clone the existing repository or pull the latest `main` branch.
2. Create a feature branch before changing application code.
3. Install Python dependencies from `requirements.txt` and frontend dependencies with `npm ci`.
4. Run `python -m pytest -q`, `npm test`, and `npm run build`.
5. Review `git diff --check`, `git status`, and the complete diff. Confirm no secrets or local databases are staged.
6. Commit the reviewed changes and push the feature branch. Merge through the repository's normal review process.

Do not copy a source-only ZIP over a Git working tree or replace the `.git` directory; keep the existing repository history intact.
