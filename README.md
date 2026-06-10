# SentinilQ / CyberSentinel

SentinilQ is a FastAPI-based ransomware detection and response backend for smart-port and industrial traffic. It loads an XGBoost inference model, evaluates network-style telemetry, scores the threat level, and records incidents across MongoDB, PostgreSQL, and Neo4j. The root page serves a dashboard-style frontend from `templates/index.html` with the static assets in `static/`.

## What the system does

The application exposes three main flows:

1. Threat detection: `/api/threat/detect` accepts traffic features, runs the model, calculates a threat score, and stores events and predictions.
2. Threat correlation: `/api/threat/correlate` combines multiple event sources and writes correlated incidents to the database graph.
3. SOAR response simulation: `/api/threat/response` simulates response actions such as host isolation, port blocking, firewall rules, and PLC overrides.

On startup, the app also initializes the PostgreSQL schema and loads the inference model and label encoders used by the detection pipeline.

## Project layout

- `main.py` - FastAPI application entrypoint
- `api/` - API routers for detection, correlation, and response
- `services/` - dataset cleaning, inference, scoring, and training helpers
- `database/` - MongoDB, PostgreSQL, and Neo4j connection helpers
- `models/` - trained model artifacts
- `datasets/` - CIC-IDS2017 and TON_IoT datasets used by the pipeline
- `templates/` - HTML dashboard served at `/`
- `static/` - CSS and browser assets

## Requirements

- Python 3.11+
- A virtual environment in `venv/`
- PostgreSQL accessible from the values in `config.py` or `.env`
- MongoDB running on `mongodb://localhost:27017` or your configured URI
- Neo4j running on `bolt://localhost:7687` or your configured URI

The default configuration is loaded from environment variables in `config.py`:

- `MONGO_URI`
- `POSTGRES_DB`
- `POSTGRES_USER`
- `POSTGRES_PASSWORD`
- `POSTGRES_HOST`
- `NEO4J_URI`
- `NEO4J_USER`
- `NEO4J_PASSWORD`
- `MODEL_PATH`

## Install

From the repository root, install dependencies into the active virtual environment:

```bash
venv\Scripts\python.exe -m pip install -r requirements.txt
```

If you need to recreate the virtual environment, make sure the packages in `requirements.txt` are installed before starting the app.

## Run

Start the API with Uvicorn:

```bash
venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8001
```

Then open:

- `http://127.0.0.1:8001/` for the dashboard
- `http://127.0.0.1:8001/docs` for the FastAPI Swagger UI

If port `8000` is blocked or already in use, use another free port such as `8001`.

## API endpoints

### `POST /api/threat/detect`
Runs the ML classifier on a traffic payload and returns:

- predicted class
- alert flag
- threat score
- severity
- confidence

It also stores the raw event and prediction in MongoDB and, for alerts, writes incident history into PostgreSQL and Neo4j.

### `GET /api/threat/alerts?limit=20`
Returns the most recent alert documents from MongoDB.

### `POST /api/threat/correlate`
Accepts a list of correlated events, computes a combined risk score, stores the incident in PostgreSQL, and updates the Neo4j graph.

### `POST /api/threat/response`
Simulates a response action against an existing incident and records the action result in PostgreSQL.

## Notes

- The root route `/` serves `templates/index.html` if it exists.
- Startup prints database/model initialization messages to the console.
- The model and encoders are loaded from `models/xgboost_model.pkl` and `datasets/training/cleaned_ton_iot.csv`.
- Some endpoints depend on local database services being reachable; if those services are offline, startup may continue but requests can fail.

## Troubleshooting

- If the app fails to bind to a port, choose another port in the Uvicorn command.
- If database writes fail, confirm PostgreSQL, MongoDB, and Neo4j are running and that the credentials in `config.py` or `.env` are correct.
- If the detection endpoint returns a MongoDB encoding error for `numpy` values, convert prediction fields to native Python types before inserting them into MongoDB.