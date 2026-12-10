# Sentinel Interactive Presentation Mode

Sentinel includes a full-screen, animated technical walkthrough for classroom demonstrations. It is designed to explain the system rather than replace the working dashboard.

## Open the presentation

- Start the Flask application after building the frontend.
- Open `http://127.0.0.1:5000`.
- Select **Presentation** in the dashboard toolbar, or press `P`.

## Keyboard controls

| Key | Action |
|---|---|
| `Left` / `Page Up` | Previous slide |
| `Right` / `Page Down` | Next slide |
| `Home` | First slide |
| `End` | Last slide |
| `P` | Switch Midnight / Projector theme |
| `F` | Toggle browser fullscreen |
| `Esc` | Exit presentation |

The on-screen navigation buttons and slide dots are also available. The layout adapts to smaller screens and respects the operating system's reduced-motion preference.

## Live demonstration

The walkthrough includes a deliberately unsafe Python teaching fixture. Selecting **Run live analysis** submits that fixture to the local `POST /api/scan` endpoint with Bandit and mypy enabled. The code is parsed and analyzed; it is not executed. The fixture contains only an obvious fake credential placeholder and uses the reserved `.invalid` domain, so it does not make a real external HTTP request.

The scan result is saved to the local SQLite history, just like a normal scan. The submitted source is not stored. The presentation then displays the actual result returned by the local analyzer, including severity counts, findings and the separate mypy status. If the Flask API is unavailable, the presentation reports the connection error rather than inventing scan results.

The synthetic sample is for demonstration only. Its findings and metrics must not be presented as a real-world benchmark.

## Presentation outline

1. Project introduction and analysis goals.
2. System architecture: Python / ZIP intake, AST, custom rules, Bandit, mypy, normalization and SQLite reports.
3. Live local scan with animated pipeline stages.
4. Actual findings returned by the local analyzer.
5. AI explanation flow, data minimization and explicit consent.
6. Security controls, limitations and closing summary.

The AI slide includes a **Generate AI summary** action after the live scan. It uses the saved scan ID and the existing `/api/assistant/chat` endpoint. If NVIDIA mode is enabled, the presentation displays a consent dialog before sending only severity counts and a compact masked summary of up to three priority findings. The original source and source evidence are not sent. Without an API key, local deterministic guidance is used.


## v0.8.2 AI summary demonstration

After running the live local scan, move to the AI assistance slide and select **Generate AI summary**. If `NVIDIA_API_KEY` is configured, the presentation asks for explicit consent before sending the scan counts and a compact masked summary of up to three priority findings to NVIDIA Nemotron. The original source file and source evidence are not sent. Without a key, the built-in local guidance mode is used.

Presentation typography was enlarged for classroom projection. The generated summary is advisory and should be checked against the actual findings.
