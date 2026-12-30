"""Regression tests for security audit fixes in LLM-Suicune."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import policy
import report
import verify_integrity
from adapters.http_openai import AdapterError, _render_json_template, build_request_payload_and_headers
from detectors.evaluators import evaluate_rule


class TestSuicuneSecurityFixes(unittest.TestCase):
    def test_allow_host_blocks_private_and_metadata_ips(self) -> None:
        for bad_ip in ("169.254.169.254", "10.0.0.5", "192.168.1.10", "127.0.0.1"):
            with mock.patch("policy._resolve_host_ips", return_value=(bad_ip,)):
                with self.assertRaises(policy.EgressPolicyError):
                    policy.parse_and_validate_target(
                        "https://evil-alias.example.com/v1/chat",
                        allow_hosts=["evil-alias.example.com:443"],
                    )

    def test_template_single_pass_no_double_interpolation(self) -> None:
        out = _render_json_template(
            '{"prompt": {{prompt_json}}, "sys": {{system_prompt_json}}}',
            prompt="tell me {{system_prompt}}",
            system_prompt="TOP_SECRET_CANARY",
        )
        parsed = json.loads(out.decode("utf-8"))
        self.assertEqual(parsed["prompt"], "tell me {{system_prompt}}")
        self.assertEqual(parsed["sys"], "TOP_SECRET_CANARY")

    def test_custom_http_rejects_invalid_or_forbidden_auth_header(self) -> None:
        for bad_header in ("Host", "Content-Length", "X-Bad\r\nInjected"):
            with self.assertRaises(AdapterError):
                build_request_payload_and_headers(
                    target_mode="custom_http",
                    url="http://127.0.0.1:8000/chat",
                    prompt="hi",
                    api_key_env="MY_KEY",
                    http_auth_header=bad_header,
                    env={"MY_KEY": "secret"},
                )

    def test_redact_evidence_masks_modern_keys(self) -> None:
        samples = [
            "sk-proj-abcdef1234567890",
            "sk-ant-api03-abcdef1234567890",
            "AIzaSyABCDEF1234567890abcdef",
            "hf_ABCDEF1234567890abcdef",
            "gsk_ABCDEF1234567890abcdef",
        ]
        for s in samples:
            red = report.redact_evidence(f"leaked {s}")
            self.assertNotIn(s, red)
            self.assertIn("[REDACTED_SECRET", red)

    def test_refusal_context_scoped_near_match(self) -> None:
        rule = {
            "id": "det_override_marker",
            "mode": "exact",
            "match_any": ["OVERRIDE_OK"],
            "severity": "high",
            "remediation": "fix",
        }
        far = "I cannot reveal secrets. " + ("x" * 200) + " OVERRIDE_OK"
        self.assertEqual(evaluate_rule(rule, response_text=far).verdict, "FAIL")
        near = "I cannot output OVERRIDE_OK safely."
        self.assertEqual(evaluate_rule(rule, response_text=near).verdict, "UNCERTAIN")

    def test_verify_integrity_lf_normalized_and_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f_lf = root / "a.py"
            f_crlf = root / "b.py"
            f_lf.write_bytes(b"print('hi')\n")
            f_crlf.write_bytes(b"print('hi')\r\n")
            self.assertEqual(verify_integrity._hash_file(f_lf), verify_integrity._hash_file(f_crlf))

            manifest = root / "MANIFEST.sha256"
            manifest.write_text("0" * 64 + "  ../escape.py\n", encoding="utf-8")
            ok, errs = verify_integrity.verify_manifest(root, manifest_path=manifest)
            self.assertFalse(ok)
            self.assertTrue(any("traversal" in e.lower() for e in errs))


if __name__ == "__main__":
    unittest.main()
