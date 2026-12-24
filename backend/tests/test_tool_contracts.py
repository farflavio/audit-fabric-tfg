"""Contratos de ejecución y evidencias: pruebas locales sin escanear objetivos reales."""
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException
from routers.results import SaveResultsRequest, save_results_to_project, ensure_proof_validation
from routers.tools import targets_for_policy
from routers.ai_router import build_vuln_playbook


class ToolScopeContractTests(unittest.TestCase):
    def test_payload_target_precedes_spoofed_header(self):
        for tool, field in {
            "nmap": "target", "enum4linux": "target",
            "sslscan": "target", "masscan": "target",
            "whatweb": "url", "web-recon": "url",
            "gobuster": "url", "kerbrute": "dc_ip",
        }.items():
            with self.subTest(tool=tool):
                self.assertEqual(
                    targets_for_policy(tool, {field: "outside.example.test"}, "inside.example.test"),
                    ["outside.example.test"],
                )

    def test_multi_target_does_not_ignore_following_hosts(self):
        self.assertEqual(
            targets_for_policy("httpx", {"targets": ["example.test", "other.test"]}, "example.test"),
            ["example.test", "other.test"],
        )
        with self.assertRaises(HTTPException):
            targets_for_policy("httpx", {"targets": ["example.test", ""]}, "example.test")


class PartialEvidenceContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_incomplete_scans_never_generate_assets_or_vulnerabilities(self):
        for status in ("partial", "timeout", "error", "failed"):
            with self.subTest(status=status):
                db = SimpleNamespace(add=MagicMock(), flush=AsyncMock(), commit=AsyncMock())
                data = SaveResultsRequest(
                    project_id="project-test", tool="nmap", target="example.test",
                    results={
                        "status": status,
                        "hosts": [{"ip": "192.0.2.10", "ports": [
                            {"port": "445", "service": "smb", "state": "open"},
                        ]}],
                    },
                )
                with patch(
                    "routers.results.get_project_for_user",
                    new=AsyncMock(return_value=SimpleNamespace(name="Proyecto autorizado")),
                ):
                    response = await save_results_to_project(
                        data, db=db, current_user=SimpleNamespace(id="operator")
                    )
                self.assertEqual(response["status"], status)
                self.assertEqual(response["created"]["assets"], 0)
                self.assertEqual(response["created"]["vulnerabilities"], 0)
                self.assertEqual(db.add.call_count, 1)
                db.commit.assert_awaited_once()


class NmapProofDeduplicationTests(unittest.IsolatedAsyncioTestCase):
    async def test_observations_are_matched_by_scan_host_and_port_title(self):
        """Two Nmap ports without a CVE must not collapse into one Proof record."""
        queries = []
        class QueryResult:
            def __init__(self, value=None):
                self.value = value
            def scalar_one_or_none(self):
                return self.value
            def scalar_one(self):
                return self.value

        async def query(sql, parameters=None):
            raw_sql = str(sql)
            queries.append((raw_sql, parameters))
            if "to_regclass" in raw_sql:
                return QueryResult("proof_validations")
            if "SELECT id" in raw_sql:
                return QueryResult(None)
            if "INSERT INTO proof_validations" in raw_sql:
                return QueryResult("validation-new")
            raise AssertionError(raw_sql)

        db = SimpleNamespace(execute=query)
        for port in ("80", "443"):
            validation_id, created = await ensure_proof_validation(
                db, project_id="00000000-0000-0000-0000-000000000001",
                vulnerability_id=None,
                title=f"Observación Nmap — 192.0.2.10:{port}/tcp abierto",
                claim="Puerto abierto observado", target="192.0.2.10",
                tool="nmap", scan_id="00000000-0000-0000-0000-000000000002",
            )
            self.assertEqual(validation_id, "validation-new")
            self.assertTrue(created)

        lookups = [(sql, params) for sql, params in queries if "SELECT id" in sql]
        self.assertEqual(len(lookups), 2)
        self.assertIn("AND title = :title", lookups[0][0])
        self.assertIn("AND target = :target", lookups[0][0])
        self.assertNotEqual(lookups[0][1]["title"], lookups[1][1]["title"])
        self.assertEqual(lookups[0][1]["scan_id"], lookups[1][1]["scan_id"])


class CrossTechnologyEvidenceTests(unittest.TestCase):
    def test_service_proofs_are_correlated_without_declaring_cve_confirmed(self):
        examples = (
            ("Microsoft IIS httpd 7.5", "web_stack"),
            ("OpenSSH 9.2", "remote_access"),
            ("PostgreSQL 15", "database_service"),
            ("Postfix smtpd", "mail_service"),
            ("BIND 9 dns server", "infrastructure_service"),
        )
        for product, family in examples:
            with self.subTest(product=product):
                plan = build_vuln_playbook({
                    "title": "Observación Nmap — puerto abierto",
                    "description": f"Producto reportado: {product}",
                })
                self.assertEqual(plan["family"], family)
                self.assertIn("evidence", plan)
                self.assertGreater(len(plan["evidence"]["items"]), 0)
                self.assertFalse(any("confirmada" in signal.lower() for signal in plan["basis"]["signals"]))


if __name__ == "__main__":
    unittest.main()
