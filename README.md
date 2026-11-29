# CipherQuest API

The analysis backend for [CipherQuest](https://pixel-perfect-red-gamma.vercel.app), an evidence-based URL intelligence platform. It accepts a URL, runs six analysis modules, scores the evidence with a transparent risk engine, and stores a full investigation report.

The website lives in a separate repository: [cipherquest-frontend](https://github.com/chitralakshmi-ops/cipherquest-frontend).

## How an investigation works

1. An authenticated user submits a URL to `POST /investigations`.
2. The API creates the record and returns an investigation code straight away, with status `running`.
3. In the background, the modules run in order. A timeline event is saved as each step finishes.
4. The risk engine produces a risk level, a confidence figure, a count of significant indicators, and a written conclusion.
5. The evidence, timeline and intelligence data are saved, and the status becomes `complete`.

If a module crashes, the investigation continues. The failure is recorded in the timeline and lowers confidence, and it is never counted as evidence of risk.

## Analysis modules

| Module | What it checks |
|---|---|
| **URL** | Structure of the address: raw IP hosts, embedded credentials, missing HTTPS, punycode, deep subdomains, unusual ports, shorteners, sensitive keywords, length |
| **Domain** | Registration record through RDAP: registrar, creation date, domain age, whether the owner is disclosed |
| **DNS** | Address, mail and nameserver records, non-resolving hosts, private addresses |
| **TLS** | Certificate issuer, validity dates, names covered, and whether it validates (expired, self-signed, wrong host) |
| **Redirects** | The redirect chain hop by hop: length, cross-domain jumps, downgrades, loops. It refuses to follow redirects to internal addresses. |
| **Threat** | Google Safe Browsing check of the submitted address and the final redirect destination |

## Risk engine

The rules are fixed and documented, so every number can be explained from the evidence.

- **Points:** High = 6, Medium = 3, Low = 1.
- **High risk:** total of 12 or more, or the reputation source lists the address as phishing or malware.
- **Medium risk:** total of 5 or more. **Low risk:** anything below that.
- "Data unavailable" findings add no risk points.
- **Confidence** starts at 100 and drops for each module that could not retrieve data: reputation 20, domain 20, and URL, DNS, TLS and redirects 15 each.
- **Significant indicators** are the High and Medium findings.

## API

| Endpoint | Auth | Description |
|---|---|---|
| `GET /health` | none | Health check |
| `POST /investigations` | bearer token | Start an investigation (rate limited) |
| `GET /investigations/{code}` | bearer token | Read your own investigation |
| `GET /reports/{code}` | none | Public report, used for shareable links |

Interactive API docs are available at `/docs` only when `ENABLE_DOCS=1` is set. They are off in production.

## Tech stack

Python 3.11, FastAPI, Uvicorn, Supabase (Postgres and Auth), httpx, dnspython, cryptography, tldextract.

## Run it locally

```bash
git clone https://github.com/chitralakshmi-ops/cipherquest-backend.git
cd cipherquest-backend
python -m venv .venv
.venv\Scripts\activate          # on macOS or Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Create a `.env` file (never commit it):

| Variable | Description |
|---|---|
| `SUPABASE_URL` | Supabase project URL, with no trailing slash |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase secret (service role) key. Backend only, never in the frontend. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing API key |
| `ALLOWED_ORIGINS` | Comma-separated website addresses allowed to call the API (default `http://localhost:8080`) |
| `ENABLE_DOCS` | Set to `1` locally to enable `/docs` |

Then start it:

```bash
uvicorn main:app --reload --port 8000
```

## Database

Four tables in Supabase, all with row-level security enabled: `investigations`, `evidence_items`, `timeline_events` and `intelligence_data`. Policies allow logged-in users to read only their own rows, and nobody to write directly. All writes come from this API using the service key. Public report links are served by this API, not by direct database access.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The suite has 116 tests covering every module, the risk engine, the pipeline (including a crashing module), the rate limiter and the API. Tests make no real network calls.

## Security notes

- Per-user rate limit: 5 investigations per 10 minutes.
- Submitted URLs are validated, and length is capped.
- The redirect and TLS modules refuse to contact hosts that resolve to private or internal addresses.
- Error handling never logs URLs or keys.
- CORS is restricted to the configured origins, and to the methods and headers the site needs.
- API docs are disabled in production.

## Deployment

Deployed on Render from the `main` branch.

- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Health check path: `/health`
- Environment variables set in the Render dashboard, never in the repository

## Known limitations

- One reputation source is checked. The other five modules are independent of it.
- Page content is not analysed.
- The rate limiter is in memory and resets when the service restarts.
- On the free hosting tier, the first request after a quiet period takes 30 to 60 seconds.

## Privacy and attribution

Submitted URLs are sent to Google Safe Browsing for the reputation check. Reputation findings carry the notice "Advisory provided by Google."
