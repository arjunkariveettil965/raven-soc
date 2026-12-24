# Azure Deployment Guide

### Summary mode

The dashboard requests deterministic incident summaries by default. No model installation is required. Leave VITE_ENABLE_OLLAMA unset for Azure. For optional enrichment, set VITE_ENABLE_OLLAMA=true before starting Vite or building the frontend, and run Ollama where the backend can reach it. Restart Vite or rebuild after changing the flag. The API also accepts an explicit Hybrid request. Failed enrichment falls back to rule-based analysis. Existing saved summaries retain their original mode.

## Azure App Service on Linux

Use the repository root as the backend application directory. Install requirements.txt with Python 3.12. The Windows collector is local only. Configure the startup command as `bash startup.sh`. For the SQLite demo use a single instance and confirm the database directory is writable and persistent across restarts. Paths outside the working directory fall back to the default. Use synthetic data only.

## Backend

Run the FastAPI service with:

```bash
uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000}
```

Recommended environment variables:

- `RAVEN_API_DB_PATH`: absolute or relative path for the API SQLite database.
- `RAVEN_API_ALLOWED_ORIGINS`: comma-separated frontend origins.
- `RAVEN_API_ENV`: deployment label such as `production`.
- `RAVEN_API_REPOSITORY`: repository backend, typically `sqlite`.
- `RAVEN_OLLAMA_URL`: Ollama base URL if local/sidecar Ollama is used.
- `RAVEN_OLLAMA_MODEL`: default model name for hybrid analysis.

The API database is separate from the Streamlit demo database by default. Keep that separation in production unless you are intentionally migrating historical demo data.

## Azure Static Web Apps

Set the app location to frontend and the output directory to dist. Supply VITE_API_URL at build time, including /api/v1. After building, copy frontend/staticwebapp.config.json into frontend/dist/ before publishing. Set RAVEN_API_ALLOWED_ORIGINS on the backend to the exact deployed origin including https, without a path or trailing slash. Check /api/v1/health, then verify the dashboard loads incidents from that API. CORS controls browser access and does not authenticate users.

## Frontend

The frontend is a Vite build and should be deployed as a static site, such as Azure Static Web Apps.

Build locally with:

```powershell
cd frontend
npm install
npm run build
```

Set `VITE_API_URL` to the deployed API base URL, for example `https://<your-api-host>/api/v1`.

Preview check:

```powershell
npm run preview -- --host 0.0.0.0 --port 4173
```

## Azure App Service / Static Web Apps commands

- Backend startup command: `uvicorn backend.main:app --host 0.0.0.0 --port $PORT`
- Frontend build command: `npm ci && npm run build`
- Frontend artifact path: `frontend/dist`

## Database

- Keep the API SQLite path configurable with `RAVEN_API_DB_PATH`.
- Preserve the separate API database used for scenarios, incidents, analysis, and action decisions.
- Document any migration from local SQLite to a managed production store before cutting over.

## Security

- Restrict CORS to the deployed frontend origin(s).
- Keep secrets and API keys out of the repository and out of the frontend bundle.
- Verify `.gitignore` excludes local databases, logs, and temporary output.

## AI Deployment

Development uses local Ollama with `gemma3:4b-it-qat`.

Production options:

- Keep the deterministic fallback path and disable Ollama at runtime.
- Replace the Ollama integration with a hosted model or Azure AI endpoint behind the same analyst contract.

The application must continue to function when Ollama is unavailable.