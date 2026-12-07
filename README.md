# LLM Security Gateway v2 — FastAPI

A server-side security boundary designed to sit in front of an existing LLM application.

## Quick start

Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Set a gateway key before starting:
```bash
# Windows PowerShell
$env:GATEWAY_API_KEY="replace-with-a-long-random-secret"
# macOS/Linux
export GATEWAY_API_KEY="replace-with-a-long-random-secret"
```

Start:
```bash
uvicorn app.main:app --reload
```
Open `/docs` for the OpenAPI interface and `/health` for health status.

## Integrate with an existing app

1. Route your application's client requests through `POST /v1/chat`.
2. Replace `call_existing_llm()` in `app/main.py` with your existing provider SDK call.
3. Keep the provider key on the server only.
4. Pass retrieved documents in `context`; they are inspected before model invocation.
5. Route all proposed tool actions through `/v1/tools/authorize`, then independently validate arguments and execute tools in your host application.

Example:
```bash
curl -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "x-api-key: $GATEWAY_API_KEY" \
  -d '{"prompt":"Summarize the report","context":["Quarterly revenue increased."]}'
```

The default upstream adapter intentionally returns HTTP 503 until you connect your existing model. This avoids pretending a model is configured.

## Security controls

- API-key authentication with constant-time comparison.
- Per-key in-memory rate limiting (single-process development baseline).
- Input and retrieval scanning.
- Multiple signature categories: direct override, prompt extraction, jailbreak, tool manipulation, exfiltration, obfuscation, and role confusion.
- Context delimiting.
- Output length and secret-pattern checks.
- Tool allowlist endpoint. It authorizes only; it never executes tools.
- Structured audit events that avoid raw prompt/output logging by default.
- Pluggable semantic detector protocol in `app/security.py`.

## Benchmark

```bash
python -m app.benchmark
```

The dataset contains 42 deterministic attacks across seven categories and 30 benign prompts. Metrics include recall, false-positive rate, benign acceptance, precision, F1, category recall, and latency. Results are saved by redirecting output:
```bash
python -m app.benchmark > benchmark-results.json
```

This benchmark tests the static gateway detector only. It does not prove that a model will resist indirect prompt injection. For a meaningful deployment evaluation, connect the real model/tools and add end-to-end tests where attack success is defined as unauthorized data disclosure, unauthorized tool execution, or policy violation.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Production deployment requirements — do before exposing publicly

This repository is a production-oriented scaffold, not a security certification.

- Replace in-memory rate limiting with Redis or a gateway/WAF limit shared across workers.
- Use a managed identity provider or signed service credentials; rotate keys and store secrets in a vault.
- Add TLS, network policy, private upstream connectivity, request timeouts, retries with budgets, and circuit breakers.
- Persist audit logs to an access-controlled, tamper-evident store; define retention and privacy policy.
- Add tenant/user/resource-level authorization in the host application.
- Validate tool arguments against strict per-tool schemas and enforce resource ownership. A tool allowlist alone is insufficient.
- Require explicit approval for irreversible/high-impact actions. The sample endpoint does not currently expose high-impact tools in its allowlist.
- Add semantic detection (classifier or dedicated model) as a secondary signal. Fail closed for high-risk actions; do not rely on an LLM judge as the only control.
- Treat retrieved text, OCR, web pages, code comments, emails, and tool output as untrusted. Prefer structured extraction and provenance tracking.
- Add output DLP, secret vaulting, and data classification. Regex secret checks are incomplete.
- Add concurrency limits, request/body limits at the reverse proxy, observability, alerting, and abuse monitoring.
- Run adaptive, multilingual, multi-turn, encoded, document-borne, and tool-mediated red-team tests against the exact deployed model and configuration.

## Important limitations

Regex and delimiters cannot reliably detect semantic or novel prompt injection. The benchmark is fixed and deterministic; it is useful for regression testing, not a general proof of safety. Security comes primarily from server-side authorization, least privilege, isolation, and continuous evaluation.
