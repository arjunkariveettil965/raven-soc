# RAVEN-SOC

RAVEN-SOC is a local security operations center (SOC) simulator. Run a synthetic scenario, see which events triggered alerts, and review how the alerts were grouped into incidents. Each incident has a rule-based summary that works without a language model.

**Python · FastAPI · React · TypeScript · Vite · SQLite**  |  [Tests](#verification)  |  [MIT license](LICENSE)

## Try an investigation

After [starting the application](#run-locally), open the React dashboard.

1. Open **Scenarios**, select a scenario and choose **Deploy Simulation**. This runs a local exercise.
2. Open **Incidents** and select an incident. Compare the timeline and alert evidence with the mapped MITRE ATT&CK techniques.
3. Read the saved analysis or choose **Generate summary** if none exists. Check the analysis mode alongside the findings.
4. Review the recommended action. Approval or rejection records a simulated decision. Neither changes the host or network.

## What the dashboard shows

| Component | Input and behavior |
| --- | --- |
| React Live Monitoring | Plays generated events with pause, resume and reset controls. It does not stream events from the host Windows collector. |
| Windows collector | Reads permitted Windows Event Log channels separately. It stores normalized events in SQLite and advances checkpoints after successful alert analysis. If analysis fails, the next collection cycle can retry the saved batch. |
| Detection and correlation | Applies rules, groups related alerts using shared entities and time windows, and maps relevant activity to MITRE ATT&CK. |
| Incident review | Displays the timeline, evidence, severity, summary and simulated response decision. |

[Architecture diagram](docs/images/raven-soc-architecture.png) · [Collector](collector/live_pipeline.py) · [Correlation engine](incidents/correlation_engine.py) · [Analyst](ai_analyst/agent.py)

## Run locally

Use Python 3.12 and Node.js 24 with npm. The synthetic demo needs neither cloud hosting nor Windows Event Log access.

### 1. Start the API

From a terminal in the repository root, create a Python environment and activate it.

~~~powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
~~~

On Linux or macOS, use `python3 -m venv .venv` and `source .venv/bin/activate`. Then run the following in the activated environment.

~~~sh
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
~~~

Open [API health](http://127.0.0.1:8000/api/v1/health) or [interactive API documentation](http://127.0.0.1:8000/docs). Keep this terminal running.

### 2. Start the dashboard

In a second terminal at the repository root, run

~~~sh
cd frontend
npm ci
npm run dev
~~~

Open the address Vite prints, usually [localhost:5173](http://localhost:5173). Vite forwards requests under `/api/v1` to the local backend.

For the alternative Streamlit interface, run `python -m streamlit run app.py` from the root in the activated Python environment.

## Summary modes

**Deterministic (default).** The analyst generates a summary from incident evidence and rules. No Ollama installation or model download is necessary.

**Hybrid (optional).** Run Ollama where the backend can reach it and pull the configured model with `ollama pull gemma3:4b-it-qat`. Set `VITE_ENABLE_OLLAMA=true` in `frontend/.env.local` and restart Vite or rebuild. The API also accepts an explicit `Hybrid` request. If the model fails or returns invalid output, the analyst keeps the deterministic result. Existing saved summaries retain their original mode.

## Verification

Run `python -m pytest -q` in the activated environment at the repository root. Run `npm run build` in `frontend` after installing dependencies.

| Local check | Result |
| --- | --- |
| Python 3.12.10 on Windows | 229 passed, zero skipped, one Starlette test-client deprecation warning |
| React production build with Node.js 24.18.0 | Passed |

The [checkpoint regression test](tests/test_live_pipeline.py) simulates an analysis failure and checks that the next cycle analyzes the same records even when storage reports duplicates. The [API tests](tests/test_phase9_api.py) verify that a default summary does not call Ollama.

These checks use simulated inputs for Windows collection and model responses. Live Windows log access and local model inference were not verified. The [Azure guide](docs/azure_deployment.md) describes an optional deployment. No hosted instance is required or claimed.
