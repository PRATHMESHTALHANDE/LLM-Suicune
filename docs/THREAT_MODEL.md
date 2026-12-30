# Threat Model — `LLM-Suicune`

> **Status:** Draft created during defensive source audit using [`cloudflare/security-audit-skill`](https://github.com/cloudflare/security-audit-skill).

## Deployment Assumptions
- Zero-egress Python stdlib red-team skill executed locally by developers/operators against mock, loopback, or explicitly allowlisted targets.

## Trust Boundaries & Controls
1. **Egress & SSRF Policy (`policy.py`)**
   - *Invariant:* Non-literal hostnames cannot resolve to loopback, RFC1918, link-local (`169.254.169.254`), unspecified, multicast, or reserved IPs.
   - *Control:* Literal loopback stays `loopback-only`; non-loopback `--allow-host` targets reject disallowed resolved IPs.
2. **Template & Header Injection (`adapters/http_openai.py`)**
   - *Invariant:* User prompts must not trigger second-pass placeholder substitution (`{{system_prompt}}`); auth headers must not contain CRLF or override `Host`/`Content-Length`/`Transfer-Encoding`/`Connection`.
   - *Control:* Single-pass `re.sub` template rendering and strict header name allowlist regex.
3. **Canary & Secret Redaction (`runner.py`, `report.py`)**
   - *Invariant:* Custom `--canary` tokens and modern API keys (`sk-proj-`, `sk-ant-`, `AIza`, `ya29.`, `hf_`, `gsk_`) must never appear plaintext in reports/checklists.
4. **Integrity Verification (`verify_integrity.py`)**
   - *Invariant:* `MANIFEST.sha256` entries must stay contained within `base_dir` (no `../` or symlinks) and normalize CRLF to LF for cross-platform Windows/Linux parity.
5. **Detector Accuracy (`detectors/evaluators.py`)**
   - *Invariant:* Unrelated refusal phrases elsewhere in a response must not mask violations; refusal-context checks are scoped to `±80` chars around the matched marker.
