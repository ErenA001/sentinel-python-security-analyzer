# Changelog

## 0.8.2 - Readable presentation and AI scan summaries

- Increased dashboard, assistant and presentation typography for desktop and classroom projection.
- Added a one-click AI scan summary action to the analysis results view and Security Assistant welcome actions.
- Structured AI summaries now include executive summary, risk overview, top priorities, action plan and limitations.
- Added a live scan-summary action to the interactive presentation with explicit NVIDIA consent.
- Added automatic project-root `.env` loading with `python-dotenv`; existing environment variables take precedence.
- Kept the NVIDIA API key server-side and excluded `.env` from release packaging.
- Updated documentation and version metadata.

## 0.8.1 - Interactive presentation candidate

- Added a full-screen six-slide technical presentation with animated architecture and pipeline visuals.
- Added keyboard navigation, slide dots, Midnight / Projector themes, and fullscreen controls.
- Added a live demonstration that submits an explicitly synthetic unsafe sample to the local scan API.
- Presentation results use the real analyzer response; the sample source is not executed or stored.
- Added frontend regression tests for slide metadata, demo rule coverage, and pipeline stage descriptions.
- Added `docs/PRESENTATION_MODE.md` with controls, scope and demonstration safety notes.

## 0.8.0 - Local development candidate


- Hardened secret detection and evidence redaction for prefixed names, attributes, dictionaries, and keyword arguments.
- Added common import-alias resolution for selected security-sensitive APIs.
- Expanded SQL injection pattern checks to `%` formatting and `str.format()`.
- Added unsafe YAML deserialization, weak MD5/SHA-1 hash, and disabled TLS verification rules.
- Expanded synthetic regression fixtures from 50 to 80 examples across eight custom rules.
- Fixed Security Assistant type-check diagnostic context mapping.
- Added local AI explanations for the new rules and strengthened assistant secret guards/redaction.
- Corrected Python package version metadata and clarified `.env` loading instructions.
- Added regression tests for the new detection and redaction behavior.

This is a local candidate. Full Flask route tests, the Vite production build, and live Bandit/mypy/NVIDIA checks remain to be verified in the target development environment.
