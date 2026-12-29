# CLAUDE.md

This file provides guidance for AI assistants (e.g., Claude Code) working in this repository.

## Repository Overview

A WAF (Web Application Firewall) detection testing tool. It sends OWASP-style
attack payloads (based on gotestwaf test cases) to a target from a Python
server and reports which requests the WAF blocks, passes, or errors on, plus a
false-positive rate measured with harmless look-alike requests.

> **For authorized security testing only.** The tool has no authentication and
> relays arbitrary requests to any target, so it listens on `127.0.0.1` only.
> Do not expose it on an untrusted network; reach a remote instance over an SSH
> tunnel.

## Project Layout

- `app.py` — Flask backend: payload catalog, request building, response
  classification, and the NDJSON streaming batch endpoint.
- `templates/index.html` — single-page UI (served by Flask).
- `test_app.py` — unittest suite; uses a local echo server to assert payloads
  arrive intact and are classified correctly.
- `cloudformation.yaml` — optional AWS test environment (ALB + AWS WAF + EC2).
- `iam/` — example IAM policies for deploying the CloudFormation stack.
- `requirements.txt` — Python dependencies.

## Development

### Install and run

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py               # http://localhost:5000
```

### Test

```bash
python -m unittest test_app
```

Targets Python 3.9+. There is no separate build or lint step.

## Git Workflow

### Branching

- Feature and AI-driven work happens on branches prefixed with `claude/`.
- Never push directly to `master` without explicit permission.

### Commits

- Write clear, imperative commit messages (e.g., `Add rate-limit test`).
- Keep commits focused and atomic — one logical change per commit.
- Do not amend published commits; create new ones instead.

### Push

Always push with tracking, retrying network failures with backoff:

```bash
git push -u origin <branch-name>
```

## Code Style

- Prefer clear, readable code over clever one-liners.
- Avoid over-engineering: do not add abstractions unless needed by at least two
  callers.
- Do not add docstrings, comments, or type annotations to code you didn't change.
- When adding attack payloads, keep them in the payload dictionaries in `app.py`
  and add a matching rule-group label; cover new request shapes with a test.

## Security

- Never commit secrets, credentials, `.env` files, or API keys.
- Keep the server bound to `127.0.0.1` and debug mode off.
- The example IAM policies use `<ACCOUNT_ID>` placeholders; do not commit real
  account IDs.
