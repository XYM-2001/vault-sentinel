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

        # Verify Gemini thought steps are captured and replayed statelessly
        fake_interactions = _FakeGeminiInteractions()
        fake_client = SimpleNamespace(interactions=fake_interactions)
        g_prov = GeminiProvider(client=fake_client)
        g_resp = await g_prov.next_action("sys", [{"role": "user", "content": "hi"}], [])
        self.assertEqual(len(g_resp.thought_steps), 1)
        self.assertEqual(g_resp.thought_steps[0]["signature"], "sig_1")

        # Turn 2 replays thought step right before function_call
        turn2_msgs = [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": "",
                "thought_steps": g_resp.thought_steps,
                "tool_calls": [{"id": "fc_1", "name": "fill_secret", "arguments": {"slot": "current_password"}}],
            },
            {"role": "tool", "call_id": "fc_1", "name": "fill_secret", "content": "{}"},
        ]
        await g_prov.next_action("sys", turn2_msgs, [])
        turn2_types = [s["type"] for s in fake_interactions.calls[1]["input"]]
        self.assertEqual(turn2_types, ["user_input", "thought", "function_call", "function_result"])
        self.assertEqual(fake_interactions.calls[1]["input"][1]["signature"], "sig_1")

    async def test_openai_malformed_tool_args_and_deterministic_two_step_and_abort(self) -> None:
        from vault_sentinel.llm.local_openai import _parse_tool_arguments

        self.assertEqual(_parse_tool_arguments('```json\n{"selector": "#btn"}\n```'), {"selector": "#btn"})
        self.assertEqual(_parse_tool_arguments("{broken json"), {})

        det = DeterministicRuleProvider()
        # Two-step login page: email input only -> fills username, then clicks Next
        step1_msg = [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "credential": {"handle": "cred_2", "change_password_url": "https://a.example.test/settings"},
                        "initial_page": {
                            "url": "https://a.example.test/login?two_step=1",
                            "title": "Sign In",
                            "notices": [],
                            "inputs": [
                                {"selector": "#username", "tag": "input", "type": "email", "name": "username", "id": "username", "has_value": False, "disabled": False}
                            ],
                            "actions": [
                                {"selector": "#next-btn", "tag": "button", "type": "submit", "text": "Next", "href": ""}
                            ],
                        },
                    }
                ),
            }
        ]
        r1 = await det.next_action("sys", step1_msg, [])
        self.assertEqual(r1.tool_calls[0].name, "fill_secret")
        self.assertEqual(r1.tool_calls[0].arguments["slot"], "username")

        # Fast-fail when error notice appears
        err_msg = [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "credential": {"handle": "cred_2"},
                        "initial_page": {
                            "url": "https://a.example.test/login",
                            "notices": ["Invalid credentials"],
                            "inputs": [],
                            "actions": [],
                        },
                    }
                ),
            }
        ]
        r_err = await det.next_action("sys", err_msg, [])
        self.assertEqual(r_err.tool_calls[0].name, "complete_rotation")
        self.assertFalse(r_err.tool_calls[0].arguments["success"])

    async def test_hybrid_provider_escalation_and_policy_parser(self) -> None:
        from vault_sentinel.llm import HybridLLMProvider, LLMResponse, ToolCall
        from vault_sentinel.models import PasswordPolicy
        from vault_sentinel.policy import is_password_policy_rejection, parse_site_password_policy

        # Adaptive policy parser extracts max length and symbol restrictions cleanly
        self.assertTrue(
            is_password_policy_rejection(["Password must be at most 16 characters and no special characters"])
        )
        self.assertFalse(is_password_policy_rejection(["Current password incorrect"]))
        adapted = parse_site_password_policy(
            ["Password must be at most 16 characters and no special characters"],
            current=PasswordPolicy(length=24, include_symbols=True),
        )
        self.assertIsNotNone(adapted)
        assert adapted is not None
        self.assertEqual(adapted.length, 16)
        self.assertFalse(adapted.include_symbols)

        # HybridLLMProvider escalates to LLM when deterministic would give up
        class _EscalationSpy:
            def __init__(self) -> None:
                self.calls = 0

            async def next_action(self, system_instruction, messages, tools):
                self.calls += 1
                return LLMResponse(
                    tool_calls=[ToolCall(id="llm_1", name="scroll", arguments={"direction": "down", "handle": "cred_x"})]
                )

        spy = _EscalationSpy()
        hybrid = HybridLLMProvider(llm_provider=spy, mode="fast_deterministic")
        # Already probed well-known and no inputs/links -> deterministic gives up -> hybrid escalates!
        unfamiliar_msgs = [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "credential": {"handle": "cred_x"},
                        "initial_page": {"url": "https://app.example.test/custom", "notices": [], "inputs": [], "actions": []},
                    }
                ),
            },
            {
                "role": "tool",
                "call_id": "det_1",
                "name": "probe_well_known_change_password",
                "content": json.dumps({"url": "https://app.example.test/custom", "notices": [], "inputs": [], "actions": []}),
            },
        ]
        resp = await hybrid.next_action("sys", unfamiliar_msgs, [])
        self.assertEqual(spy.calls, 1)
        self.assertEqual(hybrid.escalations, 1)
        self.assertEqual(resp.tool_calls[0].name, "scroll")
