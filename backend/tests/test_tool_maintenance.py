"""Defensive maintenance contracts: no remote scanning or credentials used."""
import asyncio
import json
import os
import re
import sys
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import tempfile

os.environ.setdefault("AUDITFABRIC_AUTOMATION_UPLOAD_ROOT", tempfile.mkdtemp(prefix="af-maintenance-tests-"))
from routers import automation, tools


class DelegatedSafetyTests(unittest.TestCase):
    def test_command_arguments_do_not_call_shell_for_remote_targets(self):
        # Target is input, never executable shell syntax.
        target = "sample.example.test"
        for tool in (
            "httpx", "whatweb", "wafw00f", "testssl", "subfinder",
            "dnsx", "whois", "dig", "katana", "gobuster", "ffuf",
            "nuclei",
        ):
            with self.subTest(tool=tool):
                command, seconds = automation._compose_tool_command(tool, target)
                self.assertGreater(seconds, 0)
                self.assertNotIn("-lc", command)
                self.assertNotIn("|| true", " ".join(command))
                if tool == "dnsx":
                    # DNSX consumes the host via stdin, not -d (brute force).
                    self.assertEqual(command[command.index("-l") + 1], "-")
                else:
                    self.assertTrue(any(target in x for x in command),
                                    f"{tool}: target was lost")


class ToolAvailabilityTests(unittest.TestCase):
    def test_searchsploit_placeholder_is_not_reported_as_available(self):
        with tempfile.TemporaryDirectory(prefix="af-tools-stub-") as folder:
            fake = Path(folder) / "searchsploit"
            fake.write_text('#!/bin/sh\necho "searchsploit data unavailable in this build"\nexit 127\n')
            fake.chmod(0o755)
            with patch("routers.tools.shutil.which", return_value=str(fake)):
                self.assertFalse(tools.tool_available("searchsploit"))
                self.assertTrue(tools.tool_available("nmap"))


class CatalogRoutingTests(unittest.TestCase):
    def test_33_ui_tool_cards_have_real_post_endpoints(self):
        root = Path(__file__).resolve().parents[2]
        frontend = (root / "frontend/src/pages/Tools.jsx").read_text(encoding="utf-8")
        backend = (root / "backend/routers/tools.py").read_text(encoding="utf-8")
        cards = re.findall(r'<ToolCard id="([^"]+)"', frontend)
        invokes = re.findall(r"run\('[^']+',\s*'([^']+)'", frontend)
        routes = set(re.findall(r'@router.post\("([^"]+)"\)', backend))
        self.assertEqual(len(cards), 33)
        self.assertEqual(len(set(cards)), 33)
        self.assertEqual(len(invokes), 33)
        self.assertTrue(all(endpoint in routes for endpoint in invokes),
                        [endpoint for endpoint in invokes if endpoint not in routes])


class LocalInventoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_33_cards_are_reported_without_running_scanners(self):
        available = {
            "tools": {
                name: {"installed_or_configured": name == "nmap", "integration": "manual_workflow"}
                for name in tools.AUDIT_TOOL_CARDS
            },
            "wordlists": {},
        }
        with patch.object(
            tools, "list_available_tools",
            new=AsyncMock(return_value=available),
        ) as inventory:
            result = await tools.local_tool_diagnostics(
                current_user=SimpleNamespace(id="authorized-operator"),
            )
        inventory.assert_awaited_once()
        self.assertEqual(result["status"], "inventory_only")
        self.assertEqual(result["counts"]["catalog_cards"], 33)
        self.assertEqual(result["counts"]["detected_or_configured"], 1)
        self.assertIn("nuclei", result["essential_missing"])
        self.assertEqual(len(result["tools"]), 33)


class LocalRunToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_single_json_without_status_is_marked_ok(self):
        payload = '{"Results":[],"ArtifactName":"test"}'
        result = await tools.run_tool([sys.executable, "-c", f"print({payload!r})"], timeout=4)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["Results"], [])

    async def test_json_array_is_marked_ok(self):
        result = await tools.run_tool(
            [sys.executable, "-c", "import json; print(json.dumps([{'host':'example.test'}]))"],
            timeout=4,
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["results"]), 1)

    async def test_nonzero_exit_is_not_ok(self):
        result = await tools.run_tool([sys.executable, "-c", "raise SystemExit(6)"], timeout=4)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["returncode"], 6)

    async def test_httpx_does_not_swallow_timeout(self):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(
                return_value={"status": "timeout", "error": "Tiempo límite"}
            )) as executor,
        ):
            result = await tools.run_httpx(
                tools.HttpxRequest(targets=["example.test"]),
                current_user=SimpleNamespace(id="audit"),
            )
            self.assertEqual(result["status"], "timeout")
            self.assertEqual(executor.await_args.kwargs["timeout"], 120)
            self.assertEqual(executor.await_args.kwargs["stdin_data"], b"example.test")

    async def test_httpx_empty_responses_are_partial(self):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(
                return_value={"status": "ok", "raw_output": "", "stderr": ""}
            )),
        ):
            result = await tools.run_httpx(
                tools.HttpxRequest(targets=["example.test"]),
                current_user=SimpleNamespace(id="audit"),
            )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["total"], 0)

    async def test_katana_timeout_does_not_become_zero_success(self):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(
                return_value={"status": "timeout", "error": "Plazo excedido"}
            )),
        ):
            result = await tools.run_katana(
                tools.KatanaRequest(url="https://example.test"),
                current_user=SimpleNamespace(id="audit"),
            )
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["error"], "Plazo excedido")

    async def test_katana_empty_crawl_is_partial(self):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(
                return_value={"status": "ok", "raw_output": ""}
            )),
        ):
            result = await tools.run_katana(
                tools.KatanaRequest(url="https://example.test"),
                current_user=SimpleNamespace(id="audit"),
            )
        self.assertEqual(result["status"], "partial")

    async def test_harvester_fallback_reports_partial_when_ct_source_fails(self):
        async def fake_run(cmd, **kwargs):
            if cmd[0] == "subfinder":
                return {"status": "ok", "raw_output": "sub.example.test"}
            return {"status": "error", "error": "CT unavailable"}
        with (
            patch.object(tools, "tool_available", return_value=False),
            patch.object(tools, "run_tool", new=AsyncMock(side_effect=fake_run)),
        ):
            # subfinder must be present for fallback
            def available(name):
                return name == "subfinder"
            with patch.object(tools, "tool_available", side_effect=available):
                result = await tools.run_harvester(
                    tools.HarvesterRequest(domain="example.test"),
                    current_user=SimpleNamespace(id="audit"),
                )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["hosts"], ["sub.example.test"])

    async def test_gitleaks_redacts_values_and_accepts_findings_exit_code(self):
        async def fake_scan(cmd, **kwargs):
            path = cmd[cmd.index("--report-path") + 1]
            with open(path, "w", encoding="utf-8") as file:
                json.dump([{"Description": "Example", "Secret": "FAKE_SECRET",
                            "Match": "FAKE_SECRET", "Line": "x=FAKE_SECRET",
                            "File": "fixture.txt"}], file)
            return {"status": "error", "returncode": 1}
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(side_effect=fake_scan)),
        ):
            result = await tools.run_gitleaks(
                tools.GitleaksRequest(target="/tmp/test-source"),
                current_user=SimpleNamespace(id="audit"),
            )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["total"], 1)
        self.assertNotIn("FAKE_SECRET", json.dumps(result))
        self.assertIn("[REDACTADO]", json.dumps(result))


class NucleiReadinessTests(unittest.IsolatedAsyncioTestCase):
    async def _scan(self, execution=None, profile="standard", templates=True):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "ensure_nuclei_templates", new=AsyncMock(return_value=None)),
            patch.object(tools.os, "walk", return_value=[
                ("/root/nuclei-templates", [], ["test.yaml"] if templates else []),
            ]),
            patch.object(tools, "run_tool", new=AsyncMock(
                return_value=execution if execution is not None else
                {"status": "ok", "raw_output": "", "stderr": ""}
            )) as runner,
        ):
            result = await tools.run_nuclei(
                tools.NucleiRequest(target="https://example.test", profile=profile),
                current_user=SimpleNamespace(id="test"),
            )
        return result, runner

    async def test_missing_templates_is_an_error_not_clean_scan(self):
        result, runner = await self._scan(templates=False)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["templates_available"], 0)
        self.assertEqual(runner.await_count, 0)

    async def test_empty_scan_is_inconclusive_not_clean(self):
        result, runner = await self._scan()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["templates_available"], 1)
        self.assertEqual(result["total_findings"], 0)
        self.assertEqual(runner.await_count, 1)
        cmd = runner.await_args.args[0]
        self.assertIn("-t", cmd)
        self.assertIn("-rl", cmd)
        self.assertNotIn("-silent", cmd)
        self.assertNotIn("-tl", cmd)

    async def test_valid_findings_are_retained(self):
        finding = json.dumps({"template-id": "test-id",
                              "info": {"name": "safe synthetic finding"}})
        result, _ = await self._scan({
            "status": "ok", "raw_output": finding, "stderr": "",
        })
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["total_findings"], 1)

    async def test_template_runtime_failure_is_not_clean(self):
        result, _ = await self._scan({
            "status": "ok", "raw_output": "",
            "stderr": "[FTL] Could not run nuclei: no templates provided for scan",
        })
        self.assertEqual(result["status"], "error")

    async def test_pro_profile_does_not_restrict_tags(self):
        _, runner = await self._scan(profile="pro")
        self.assertNotIn("-tags", runner.await_args.args[0])


if __name__ == "__main__":
    unittest.main()
