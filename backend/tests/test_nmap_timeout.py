"""Comportamiento de los tiempos límite sin escanear dominios reales."""
import asyncio
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from routers import tools


class NmapTimeoutTests(unittest.IsolatedAsyncioTestCase):
    async def test_each_profile_has_distinct_safe_bound(self):
        budgets = {"quick": 420, "full": 900, "stealth": 600, "vuln": 900, "udp": 600}
        for profile, expected in budgets.items():
            with self.subTest(profile=profile):
                with (
                    patch.object(tools, "tool_available", return_value=True),
                    patch.object(tools, "run_tool", new=AsyncMock(return_value={"status": "ok", "hosts": []})) as executor,
                ):
                    response = await tools.run_nmap(
                        tools.NmapRequest(target="example.test", profile=profile),
                        current_user=SimpleNamespace(id="authorized"),
                    )
                    self.assertEqual(response["status"], "ok")
                    self.assertEqual(executor.await_args.kwargs["timeout"], expected)
                    self.assertEqual(executor.await_args.args[0][-1], profile)

    async def test_timeout_is_classified_without_inventing_a_finding(self):
        with (
            patch.object(tools, "tool_available", return_value=True),
            patch.object(tools, "run_tool", new=AsyncMock(return_value={
                "status": "timeout", "error": "Tiempo límite de 420s excedido"
            })),
        ):
            result = await tools.run_nmap(
                tools.NmapRequest(target="example.test", profile="quick"),
                current_user=SimpleNamespace(id="authorized"),
            )
            self.assertEqual(result["status"], "timeout")
            self.assertEqual(result["profile"], "quick")
            self.assertIn("conectividad", result["advice"])
            self.assertNotIn("vulnerabilities", result)

    async def test_unknown_profile_is_rejected(self):
        with patch.object(tools, "tool_available", return_value=True):
            with self.assertRaises(HTTPException) as error:
                await tools.run_nmap(
                    tools.NmapRequest(target="example.test", profile="unknown"),
                    current_user=SimpleNamespace(id="authorized"),
                )
            self.assertEqual(error.exception.status_code, 422)

    async def test_timeout_stops_child_process(self):
        # Sólo se ejecuta Python local; no hay actividad de red.
        result = await tools.run_tool(
            [sys.executable, "-c", "import time; time.sleep(3)"],
            timeout=0.1,
        )
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["timeout_seconds"], 0.1)


if __name__ == "__main__":
    unittest.main()
