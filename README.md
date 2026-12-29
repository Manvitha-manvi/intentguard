# IntentGuard

A prototype runtime authorization layer for AI agents. Each tool call an agent requests is checked and then allowed, blocked or held for human approval.

## Features
- Live AI agent using a Groq-hosted model
- Rule-based risk scoring against the task and permitted tools
- Pattern-based detection of prompt injection and secrets
- Human approval for medium-risk actions
- Audit log
- `/api/check` endpoint for external agents

## Files
- `app.py`: backend, agent loop and API
- `guard.py`: security rules
- `static/index.html`: web console
- `requirements.txt`: dependencies

## Run locally
```bash
pip install -r requirements.txt
export GROQ_API_KEY="your_key"      # PowerShell: $env:GROQ_API_KEY="your_key"
uvicorn app:app --port 8000
```
Open http://localhost:8000

## Environment variables
| Name | Purpose |
|---|---|
| `GROQ_API_KEY` | Required for the agent |
| `APP_PASSWORD` | Protects the web console |
| `COMPANIES` | JSON of API keys and policies for `/api/check` |
| `GROQ_MODEL`, `LLM_URL` | Optional model settings |

## Deploy on Render
- Build: `pip install -r requirements.txt`
- Start: `uvicorn app:app --host 0.0.0.0 --port $PORT`

## Limitations
This is a research prototype, not production security.
- Files and email are sandboxed.
- Simple rules and patterns can be bypassed.
- `/api/check` relies on the caller to report context and enforce the decision.
- On free hosting, the audit log may be lost on restart.
- It has not yet been evaluated against security benchmarks.
