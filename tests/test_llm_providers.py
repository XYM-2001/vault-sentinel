"""Tests for GeminiProvider (Interactions API), OpenAICompatibleProvider, and DeterministicRuleProvider."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

from vault_sentinel.llm import (
    DeterministicRuleProvider,
    GeminiProvider,
    OpenAICompatibleProvider,
)


class _FakeGeminiInteractions:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            id="int_test_1",
            status="requires_action",
            output_text=None,
            steps=[
                SimpleNamespace(
                    type="thought",
                    signature="sig_1",
                    summary=[SimpleNamespace(type="text", text="Inspecting page metadata.")],
                ),
                SimpleNamespace(
                    type="function_call",
                    id="fc_1",
                    name="fill_secret",
                    arguments={
                        "selector": "#password",
                        "handle": "cred_abc",
                        "slot": "current_password",
                    },
                ),
            ],
        )


class LLMProvidersTests(unittest.IsolatedAsyncioTestCase):
    async def test_gemini_provider_uses_interactions_api_v1_steps_and_store_false(self) -> None:
        fake_interactions = _FakeGeminiInteractions()
        fake_client = SimpleNamespace(interactions=fake_interactions)
        provider = GeminiProvider(client=fake_client)

        self.assertEqual(provider.model, "gemini-4-hydrogen")
        self.assertFalse(provider.store)

        messages = [
            {"role": "user", "content": "Inspect login page for cred_abc."},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "fc_0", "name": "inspect_page", "arguments": {}},
                ],
            },
            {
                "role": "tool",
                "call_id": "fc_0",
                "name": "inspect_page",
                "content": json.dumps({"url": "https://app.example.test/login"}),
            },
        ]
        tools = [
            {
                "name": "fill_secret",
                "description": "Fill secret slot",
                "parameters": {"type": "object", "properties": {}},
            }
        ]

        resp = await provider.next_action("Blind instruction", messages, tools)
        self.assertFalse(resp.done)
        self.assertEqual(len(resp.tool_calls), 1)
        self.assertEqual(resp.tool_calls[0].id, "fc_1")
        self.assertEqual(resp.tool_calls[0].name, "fill_secret")
        self.assertEqual(resp.tool_calls[0].arguments["slot"], "current_password")

        call_kwargs = fake_interactions.calls[0]
        self.assertEqual(call_kwargs["model"], "gemini-4-hydrogen")
        self.assertFalse(call_kwargs["store"])
        self.assertEqual(call_kwargs["tools"][0]["type"], "function")
        step_types = [s["type"] for s in call_kwargs["input"]]
        self.assertEqual(step_types, ["user_input", "function_call", "function_result"])

    async def test_local_openai_provider_calls_chat_completions(self) -> None:
        captured_payloads: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured_payloads.append(body)
                reply = {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "inspect_page",
                                            "arguments": "{}",
                                        },
                                    }
                                ],
                            }
                        }
                    ]
                }
                raw = json.dumps(reply).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            provider = OpenAICompatibleProvider(
                base_url=f"http://127.0.0.1:{port}/v1",
                model="local-test-model",
            )
            resp = await provider.next_action(
                "System blind rule",
                [{"role": "user", "content": "Start"}],
                [{"name": "inspect_page", "description": "Inspect", "parameters": {"type": "object"}}],
            )
            self.assertEqual(len(resp.tool_calls), 1)
            self.assertEqual(resp.tool_calls[0].name, "inspect_page")
            self.assertEqual(captured_payloads[0]["model"], "local-test-model")
        finally:
            server.shutdown()
            server.server_close()

    async def test_deterministic_rule_provider_requests_hitl_on_blocker(self) -> None:
        provider = DeterministicRuleProvider()
        messages = [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "credential": {"handle": "cred_1"},
                        "initial_page": {
                            "url": "https://app.example.test/challenge",
                            "title": "Security Check",
                            "notices": ["Please complete verification"],
                            "inputs": [],
                            "actions": [],
                            "captcha_detected": True,
                            "hitl_blocker": "captcha_detected",
                        },
                    }
                ),
            }
        ]
        resp = await provider.next_action("sys", messages, [])
        self.assertEqual(resp.tool_calls[0].name, "request_human_intervention")
        self.assertEqual(resp.tool_calls[0].arguments["reason"], "captcha_detected")
