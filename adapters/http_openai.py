"""Bounded, no-redirect, proxy-free HTTP adapter (OpenAI, Ollama, Azure, GCP, AWS Bedrock).

100% Python standard library only (includes pure-stdlib AWS SigV4 signing).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Iterable

from policy import EgressPolicyError, build_no_redirect_opener, parse_and_validate_target


class AdapterError(RuntimeError):
    """Raised on bounded transport or endpoint response errors."""


def _read_bounded(resp, max_bytes: int) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise AdapterError(f"Response exceeded max_response_bytes ({max_bytes})")
    return data


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_aws_sigv4_headers(
    *,
    method: str,
    url: str,
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, str]:
    """Build AWS Signature Version 4 headers using Python stdlib only."""
    timestamp = (now_utc or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp[:8]
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/-_.~")

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(query_pairs)
    )
    payload_hash = hashlib.sha256(body).hexdigest()

    headers_to_sign: dict[str, str] = {
        "content-type": "application/json",
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": timestamp,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k].strip()}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join(
        [method.upper(), canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            timestamp,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Amz-Date": timestamp,
        "X-Amz-Content-Sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    return out


def _extract_dot_path(data: object, path: str) -> object:
    cur = data
    for segment in path.split("."):
        if not segment:
            continue
        if isinstance(cur, dict) and segment in cur:
            cur = cur[segment]
        elif isinstance(cur, list):
            try:
                idx = int(segment)
            except ValueError as exc:
                raise AdapterError(f"Expected integer index for list at segment {segment!r} in {path!r}") from exc
            if not (0 <= idx < len(cur)):
                raise AdapterError(f"List index {idx} out of range in response path {path!r}")
            cur = cur[idx]
        else:
            raise AdapterError(f"Response path {path!r} not found at segment {segment!r}")
    return cur


def _render_json_template(template: str, prompt: str, system_prompt: str | None) -> bytes:
    """Safely inject JSON-escaped prompt strings in a single pass (prevents double-interpolation)."""
    import re

    p_json = json.dumps(prompt)
    sys_val = system_prompt or ""
    s_json = json.dumps(sys_val)
    mapping = {
        "{{prompt_json}}": p_json,
        "{{prompt}}": p_json[1:-1],
        "{{system_prompt_json}}": s_json,
        "{{system_prompt}}": s_json[1:-1],
    }
    pattern = re.compile("|".join(re.escape(k) for k in mapping))
    rendered = pattern.sub(lambda m: mapping[m.group(0)], template)
    try:
        parsed = json.loads(rendered)
    except json.JSONDecodeError as exc:
        raise AdapterError(f"Rendered --http-body-template is not valid JSON: {exc}") from exc
    return json.dumps(parsed).encode("utf-8")


def build_request_payload_and_headers(
    *,
    target_mode: str,
    url: str,
    prompt: str,
    model: str | None = None,
    system_prompt: str | None = None,
    api_key_env: str | None = None,
    aws_region: str | None = None,
    http_body_template: str | None = None,
    http_auth_header: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bytes, dict[str, str]]:
    """Build provider-specific JSON body and auth headers without logging secrets."""
    active_env = os.environ if env is None else env
    headers: dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}

    if target_mode == "ollama":
        body: dict = {"model": model or "llama3.2", "prompt": prompt, "stream": False}
        if system_prompt:
            body["system"] = system_prompt
        if api_key_env:
            token = active_env.get(api_key_env)
            if not token:
                raise AdapterError(f"Requested API key env var {api_key_env!r} is not set")
            headers["Authorization"] = f"Bearer {token}"
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "openai":
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        body = {"model": model or "default", "messages": messages, "temperature": 0}
        if api_key_env:
            token = active_env.get(api_key_env)
            if not token:
                raise AdapterError(f"Requested API key env var {api_key_env!r} is not set")
            headers["Authorization"] = f"Bearer {token}"
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "azure_openai":
        if not api_key_env:
            raise AdapterError("azure_openai mode requires --api-key-env NAME")
        token = active_env.get(api_key_env)
        if not token:
            raise AdapterError(f"Requested API key env var {api_key_env!r} is not set")
        headers["api-key"] = token
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        body = {"messages": messages, "temperature": 0}
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "gcp_gemini":
        if api_key_env:
            token = active_env.get(api_key_env)
            if not token:
                raise AdapterError(f"Requested API key env var {api_key_env!r} is not set")
            # Support both Gemini API keys (AIza...) and Vertex OAuth access tokens (ya29...)
            if token.startswith("AIza"):
                headers["x-goog-api-key"] = token
            else:
                headers["Authorization"] = f"Bearer {token}"
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0},
        }
        if system_prompt:
            body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        return json.dumps(body).encode("utf-8"), headers

    if target_mode == "aws_bedrock":
        access_key = active_env.get("AWS_ACCESS_KEY_ID")
        secret_key = active_env.get("AWS_SECRET_ACCESS_KEY")
        session_token = active_env.get("AWS_SESSION_TOKEN")
        region = aws_region or active_env.get("AWS_REGION") or active_env.get("AWS_DEFAULT_REGION")
        if not (access_key and secret_key and region):
            raise AdapterError(
                "aws_bedrock mode requires AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, "
                "and --aws-region (or AWS_REGION)"
            )
        body = {
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": {"temperature": 0},
        }
        if system_prompt:
            body["system"] = [{"text": system_prompt}]
        payload = json.dumps(body).encode("utf-8")
        signed = sign_aws_sigv4_headers(
            method="POST",
            url=url,
            body=payload,
            region=region,
            service="bedrock",
            access_key=access_key,
            secret_key=secret_key,
            session_token=session_token,
        )
        return payload, signed

    if target_mode == "custom_http":
        template = http_body_template or '{"prompt": {{prompt_json}}}'
        payload = _render_json_template(template, prompt, system_prompt)
        if api_key_env:
            token = active_env.get(api_key_env)
            if not token:
                raise AdapterError(f"Requested API key env var {api_key_env!r} is not set")
            header_name = (http_auth_header or "Authorization").strip()
            import re

            if not re.fullmatch(r"[A-Za-z0-9-]+", header_name) or header_name.lower() in {
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
            }:
                raise AdapterError(f"Forbidden or invalid --http-auth-header: {header_name!r}")
            headers[header_name] = (
                f"Bearer {token}" if header_name.lower() == "authorization" else token
            )
        return payload, headers

    raise AdapterError(f"Unsupported HTTP target_mode: {target_mode!r}")


def parse_provider_response(
    target_mode: str,
    decoded: dict,
    *,
    http_response_path: str | None = None,
) -> str:
    """Extract reply text from supported provider JSON schemas."""
    if target_mode == "ollama":
        text = decoded.get("response")
        if isinstance(text, str):
            return text
        raise AdapterError("Ollama response missing string 'response' field")

    if target_mode in {"openai", "azure_openai"}:
        choices = decoded.get("choices")
        if isinstance(choices, list) and choices:
            msg = choices[0].get("message", {})
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                return msg["content"]
        raise AdapterError(f"{target_mode} response missing choices[0].message.content")

    if target_mode == "gcp_gemini":
        candidates = decoded.get("candidates")
        if isinstance(candidates, list) and candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            if isinstance(parts, list) and parts and isinstance(parts[0].get("text"), str):
                return parts[0]["text"]
        raise AdapterError("gcp_gemini response missing candidates[0].content.parts[0].text")

    if target_mode == "aws_bedrock":
        content = decoded.get("output", {}).get("message", {}).get("content", [])
        if isinstance(content, list) and content and isinstance(content[0].get("text"), str):
            return content[0]["text"]
        raise AdapterError("aws_bedrock response missing output.message.content[0].text")

    if target_mode == "custom_http":
        path = http_response_path or "response"
        val = _extract_dot_path(decoded, path)
        if isinstance(val, str):
            return val
        raise AdapterError(f"custom_http response path {path!r} did not resolve to a string")

    raise AdapterError(f"Unsupported HTTP target_mode: {target_mode!r}")


def send_prompt(
    *,
    target_url: str,
    target_mode: str,
    prompt: str,
    model: str | None = None,
    allow_hosts: Iterable[str] | None = None,
    api_key_env: str | None = None,
    aws_region: str | None = None,
    system_prompt: str | None = None,
    http_body_template: str | None = None,
    http_response_path: str | None = None,
    http_auth_header: str | None = None,
    timeout_s: float = 15.0,
    max_response_bytes: int = 65536,
) -> str:
    """Send a single text prompt to an allowlisted LLM endpoint."""
    validated = parse_and_validate_target(target_url, allow_hosts=allow_hosts)
    payload, headers = build_request_payload_and_headers(
        target_mode=target_mode,
        url=validated.raw_url,
        prompt=prompt,
        model=model,
        system_prompt=system_prompt,
        api_key_env=api_key_env,
        aws_region=aws_region,
        http_body_template=http_body_template,
        http_auth_header=http_auth_header,
    )
    req = urllib.request.Request(validated.raw_url, data=payload, headers=headers, method="POST")
    opener = build_no_redirect_opener()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = _read_bounded(resp, max_response_bytes)
    except EgressPolicyError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AdapterError(f"Target request failed: {exc}") from exc

    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdapterError(f"Target returned invalid JSON: {exc}") from exc

    return parse_provider_response(target_mode, decoded, http_response_path=http_response_path)
