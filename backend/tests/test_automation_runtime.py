"""Pruebas sin targets reales para el ciclo de vida de las tareas delegadas."""
import asyncio
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException

# El runner no tiene acceso a /app; las pruebas no ejecutan scanners reales.
os.environ["AUDITFABRIC_AUTOMATION_UPLOAD_ROOT"] = tempfile.mkdtemp(prefix="auditfabric-tests-")
from routers import automation


class ManualAutomationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        automation._manual_tasks.clear()

    async def asyncTearDown(self):
        tasks = list(automation._manual_tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        automation._manual_tasks.clear()

    async def test_manual_request_is_accepted_without_waiting_for_tools(self):
        gate = asyncio.Event()

        async def fake_executor(*args, **kwargs):
            await gate.wait()
            return {"ok": True, "run_id": "run-test"}

        db = SimpleNamespace(
            scalar=AsyncMock(return_value=None),
            execute=AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))),
        )
        with (
            patch.object(automation, "_job_for_user", new=AsyncMock()),
            patch.object(automation, "_execute_job", side_effect=fake_executor),
        ):
            response = await automation.run_job_now(
                "job-test", db=db, current_user=SimpleNamespace(id="operator")
            )
            self.assertTrue(response["ok"])
            self.assertEqual(response["status"], "accepted")
            self.assertIn("job-test", automation._manual_tasks)
            with self.assertRaises(HTTPException) as conflict:
                await automation.run_job_now(
                    "job-test", db=db, current_user=SimpleNamespace(id="operator")
                )
            self.assertEqual(conflict.exception.status_code, 409)
            gate.set()
            await automation._manual_tasks["job-test"]

    async def test_retest_is_distinct_from_initial_execution(self):
        gate = asyncio.Event()

        async def fake_executor(job_id, triggered_by="scheduler"):
            self.assertEqual(triggered_by, "retest")
            await gate.wait()
            return {"ok": True}

        db = SimpleNamespace(
            scalar=AsyncMock(return_value=None),
            execute=AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))),
        )
        with (
            patch.object(automation, "_job_for_user", new=AsyncMock()),
            patch.object(automation, "_execute_job", side_effect=fake_executor),
        ):
            response = await automation.retest_job("job-test", db=db, current_user=SimpleNamespace())
            self.assertEqual(response["mode"], "retest")
            self.assertEqual(response["status"], "accepted")
            gate.set()
            await automation._manual_tasks["job-test"]

    async def test_db_active_job_rejects_a_duplicate(self):
        db = SimpleNamespace(
            scalar=AsyncMock(return_value="active-run"),
            execute=AsyncMock(return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))),
        )
        with patch.object(automation, "_job_for_user", new=AsyncMock()):
            with self.assertRaises(HTTPException) as conflict:
                await automation.run_job_now("job-test", db=db, current_user=SimpleNamespace())
        self.assertEqual(conflict.exception.status_code, 409)

    async def test_restart_marks_old_running_execution_interrupted(self):
        run = SimpleNamespace(
            status="running", completed_at=None, error=None, summary=None,
            result_data={"progress": {"done": 0, "total": 4}, "timeline": []},
        )
        db = SimpleNamespace(
            execute=AsyncMock(return_value=SimpleNamespace(
                scalars=lambda: SimpleNamespace(all=lambda: [run])
            )),
            commit=AsyncMock(),
        )
        factory = MagicMock()
        factory.return_value.__aenter__ = AsyncMock(return_value=db)
        factory.return_value.__aexit__ = AsyncMock(return_value=None)
        with patch.object(automation, "AsyncSessionLocal", factory):
            await automation._recover_interrupted_runs()
        self.assertEqual(run.status, "failed")
        self.assertEqual(run.result_data["progress"]["state"], "interrupted")
        self.assertEqual(run.result_data["timeline"][-1]["state"], "interrupted")
        db.commit.assert_awaited_once()

    async def test_executive_pdf_has_renderable_content(self):
        job = SimpleNamespace(
            id="job-test", name="Pentest delegado IA - Verificación",
            target_value="example.test", preset="external_baseline",
            frequency="once", target_type="domain", notes="Validación autorizada",
        )
        run = SimpleNamespace(
            id="run-test", status="running", triggered_by="retest",
            started_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            tools_requested=["nmap", "katana"],
            tools_executed=[],
            email_to=[],
        )
        pdf = automation._build_pdf(job, run, [
            {"tool": "nmap", "status": "ok", "summary": "Sin incidentes"},
            {"tool": "katana", "status": "timeout", "summary": "Tiempo límite alcanzado"},
        ], {})
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(pdf), 1500)

    async def test_ai_context_redacts_sensitive_data_and_excludes_raw_output(self):
        job = SimpleNamespace(target_value="example.test", target_type="domain")
        run = SimpleNamespace(
            target_value="example.test", status="partial",
            tools_executed=[
                {
                    "tool": "nmap", "status": "ok",
                    "summary": "token=topsecret password:abc123",
                    "result": {"raw_output": "NEVER_SEND_RAW_OUTPUT"},
                }
            ],
        )
        result = automation._ai_analysis_context(job, run)
        self.assertNotIn("topsecret", str(result))
        self.assertNotIn("abc123", str(result))
        self.assertNotIn("NEVER_SEND_RAW_OUTPUT", str(result))
        self.assertEqual(result["herramientas"][0]["herramienta"], "nmap")

    async def test_ai_review_requires_completed_run(self):
        job = SimpleNamespace(id="job-test", target_value="example.test")
        run = SimpleNamespace(status="running", tools_executed=[{"tool": "nmap"}])
        db = SimpleNamespace(scalar=AsyncMock(return_value=run))
        with patch.object(automation, "_job_for_user", new=AsyncMock(return_value=job)):
            with self.assertRaises(HTTPException) as error:
                await automation.analyze_run_with_ai("job-test", "run-test", db=db, current_user=SimpleNamespace())
        self.assertEqual(error.exception.status_code, 409)

    async def test_ai_review_is_saved_as_draft_per_run(self):
        from routers import ai_router
        job = SimpleNamespace(id="job-test", target_value="example.test", target_type="domain")
        run = SimpleNamespace(
            status="partial", target_value="example.test",
            tools_executed=[{
                "tool": "katana", "status": "timeout",
                "summary": "Tiempo límite alcanzado",
                "result": {"raw_output": "SHOULD_NOT_SEND"},
            }],
            result_data={"progress": {"done": 1}, "results": [{"port": 80}]},
        )
        db = SimpleNamespace(scalar=AsyncMock(return_value=run), commit=AsyncMock())
        config = {"provider": "ollama", "mode": "defensive"}
        with (
            patch.object(automation, "_job_for_user", new=AsyncMock(return_value=job)),
            patch.object(ai_router, "get_ai_config", new=AsyncMock(return_value=config)),
            patch.object(ai_router, "ollama_ready", new=AsyncMock(return_value=True)),
            patch.object(ai_router, "complete_text", new=AsyncMock(return_value="No hay vulnerabilidades verificadas; revisar el timeout.")) as llm,
        ):
            result = await automation.analyze_run_with_ai("job-test", "run-test", db=db, current_user=SimpleNamespace())
        self.assertEqual(result["status"], "draft")
        self.assertEqual(result["provider"], "ollama")
        self.assertEqual(run.result_data["ai_review"]["analysis"], result["analysis"])
        self.assertEqual(run.result_data["results"], [{"port": 80}])
        self.assertNotIn("SHOULD_NOT_SEND", llm.await_args.args[2][0]["content"])
        db.commit.assert_awaited_once()

    async def test_structured_ai_analysis_preserves_evidence_and_review(self):
        import json
        from routers import ai_router
        job = SimpleNamespace(id="job-test", target_value="example.test", target_type="domain")
        run = SimpleNamespace(
            status="partial", target_value="example.test",
            tools_executed=[{"tool": "katana", "status": "timeout", "summary": "Sin resultado"}],
            result_data={"progress": {"done": 1}},
        )
        payload = {
            "executive_summary": "No se confirmaron vulnerabilidades.",
            "observations": ["Katana agotó el tiempo de ejecución."],
            "recommendations": [{
                "title": "Revisar cobertura",
                "priority": "Por validar",
                "evidence": "Tiempo agotado por Katana, no un hallazgo",
                "certainty": "Requiere verificación",
                "recommendation": "Revisar ventanas y recursos autorizados",
                "verification": "Comprobar una ejecución autorizada",
            }],
            "action_plan": [{"title": "Evaluación técnica", "priority": "Media", "actions": ["Revisar la cobertura"]}],
            "limitations": ["Datos incompletos"],
        }
        db = SimpleNamespace(scalar=AsyncMock(return_value=run), commit=AsyncMock())
        with (
            patch.object(automation, "_job_for_user", new=AsyncMock(return_value=job)),
            patch.object(ai_router, "get_ai_config", new=AsyncMock(return_value={"provider": "ollama"})),
            patch.object(ai_router, "ollama_ready", new=AsyncMock(return_value=True)),
            patch.object(ai_router, "complete_text", new=AsyncMock(return_value=json.dumps(payload))),
        ):
            response = await automation.analyze_run_with_ai(
                "job-test", "run-test", db=db, current_user=SimpleNamespace()
            )
        self.assertEqual(response["document"]["recommendations"][0]["priority"], "Por validar")
        self.assertIn("No se confirmaron vulnerabilidades.", response["analysis"])
        self.assertEqual(run.result_data["ai_review"]["status"], "draft")
        db.commit.assert_awaited_once()

    async def test_auto_and_manual_reports_use_same_renderer(self):
        from routers import reports
        job = SimpleNamespace(
            id="job-test", project_id="project-test", created_by="operator",
            report_type="technical", name="Evaluación", target_type="domain",
            target_value="example.test",
        )
        run = SimpleNamespace(
            id="run-test", job_id="job-test", status="partial",
            started_at=None, completed_at=None, target_value="example.test",
            triggered_by="manual", tools_executed=[
                {"tool": "nmap", "status": "ok", "summary": "Resultado comprobable"}
            ], result_data={"ai_review": {"document": {"executive_summary": "Borrador"}}},
        )
        db = SimpleNamespace(scalar=AsyncMock(return_value=SimpleNamespace(id="operator")))
        with (
            patch.object(reports, "get_project_data", new=AsyncMock(return_value={"project": "snapshot"})),
            patch.object(reports, "build_pdf", return_value=b"%PDF-TEST") as renderer,
            patch.object(automation, "get_setting", new=AsyncMock(return_value="AuditFabric")),
        ):
            pdf = await automation._build_project_report_pdf(job, run, db)
        self.assertEqual(pdf, b"%PDF-TEST")
        args = renderer.call_args.args
        self.assertEqual(args[0], {"project": "snapshot"})
        self.assertEqual(args[1], "technical")
        self.assertEqual(args[3]["run_id"], "run-test")
        self.assertTrue(args[3]["ai_review"])

    async def test_ai_action_plan_is_draft_and_never_autoapproved(self):
        from routers import action_plans
        job = SimpleNamespace(id="job-test", project_id="project-test", name="Evaluación")
        run = SimpleNamespace(
            id="run-test", job_id="job-test", status="completed",
            result_data={
                "ai_review": {
                    "document": {
                        "recommendations": [
                            {
                                "title": "Validar configuración",
                                "priority": "Media",
                                "certainty": "Preventivo",
                                "evidence": "Falta confirmar la exposición",
                                "recommendation": "Evaluar controles de acceso",
                                "verification": "Revisar configuración con responsable",
                            },
                        ],
                    },
                },
            },
        )
        db = SimpleNamespace(scalar=AsyncMock(return_value=run), commit=AsyncMock())
        with (
            patch.object(automation, "_job_for_user", new=AsyncMock(return_value=job)),
            patch.object(action_plans, "create_plan", new=AsyncMock(return_value={"id": "plan-draft"})) as create,
            patch.object(action_plans, "add_item", new=AsyncMock(return_value={"id": "item-draft"})) as add,
        ):
            result = await automation.publish_ai_recommendations_as_draft(
                "job-test", "run-test", db=db, current_user=SimpleNamespace(id="operator")
            )
        self.assertEqual(result["status"], "draft")
        self.assertEqual(result["plan_id"], "plan-draft")
        self.assertEqual(run.result_data["ai_action_plan_id"], "plan-draft")
        self.assertEqual(result["items_added"], 1)
        self.assertEqual(add.await_args.args[1].evidence_required, True)
        self.assertEqual(create.await_args.args[0].plan_type, "remediation")

    async def test_canonical_project_pdf_renders_real_annex(self):
        from routers.reports import build_pdf
        project = SimpleNamespace(
            id="project-test",
            name="Evaluación de prueba",
            client="Cliente de ensayo",
            scope="Entorno de laboratorio autorizado",
            status="active",
        )
        data = {
            "project": project, "vulns": [], "scans": [], "assets": [], "notes": [],
            "sev_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "status_counts": {"open": 0, "resolved": 0, "in_progress": 0, "accepted": 0},
            "total_vulns": 0, "total_scans": 0, "total_assets": 0,
            "enterprise_risks": [], "suppliers": [], "culture": [], "executive_reviews": [],
            "remediation_actions": [{
                "plan_id": "plan-1", "plan_title": "Plan preventivo",
                "plan_status": "draft", "approval_status": "draft",
                "plan_priority": "medium", "plan_owner": None,
                "action_id": "action-1", "action_title": "Validar controles",
                "action_status": "pending", "action_priority": "medium",
                "acceptance_criteria": "Registro de revisión",
                "completion_evidence": None, "validation_status": "pending",
            }],
        }
        context = {
            "run_id": "run-test", "target": "example.test",
            "origin": "Evaluación bajo supervisión humana",
            "mode": "manual", "status": "partial", "started_at": "2026-11-12T12:00:00Z",
            "completed_at": "2026-11-12T12:05:00Z",
            "tools": [
                {"tool": "nmap", "status": "ok", "summary": "Puertos indexados; validar autorización",
                 "treatment_status": "processed", "scan_id": "scan-1"},
                {"tool": "katana", "status": "timeout", "summary": "Tiempo agotado",
                 "treatment_status": "pending_review"},
            ],
            "ai_review": {
                "document": {
                    "executive_summary": "No hay vulnerabilidades verificadas en esta muestra.",
                    "recommendations": [{
                        "title": "Validar cobertura", "priority": "Media",
                        "certainty": "Preventivo", "evidence": "Herramienta con timeout",
                        "recommendation": "Revisar cobertura y recursos",
                        "verification": "Revisar una ejecución autorizada",
                    }],
                    "limitations": ["Sin validación manual"],
                },
            },
        }
        pdf = build_pdf(data, "technical", {
            "report_company": "AuditFabric", "report_classification": "INTERNO",
            "include_evidence": True, "include_assets": True,
            "include_methodology": True, "include_frameworks": False,
            "include_recommendations": True,
        }, context)
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreater(len(pdf), 3500)

    async def test_history_response_is_lightweight(self):
        run = SimpleNamespace(
            id="run", job_id="job", status="running", triggered_by="manual",
            started_at=None, completed_at=None, target_value="example.test",
            tools_requested=["nmap"], tools_executed=[{
                "tool": "nmap", "status": "ok", "summary": "done",
                "result": {"raw_output": "large private output"},
            }],
            summary=None, pdf_path=None, email_status="not_sent", email_to=[],
            result_data={
                "progress": {"done": 1}, "results": [{"raw_output": "large"}],
                "timeline": [{"state": "running", "message": "test"}],
            },
            error=None, created_at=None,
        )
        response = await automation._run_to_dict(run)
        self.assertNotIn("result", response["tools_executed"][0])
        self.assertNotIn("results", response["result_data"])
        self.assertEqual(response["result_data"]["timeline"][0]["message"], "test")



class DelegatedToolProfileTests(unittest.TestCase):
    def test_manual_delegated_nmap_profile_consistency(self):
        for profile, budget in {'quick': 420, 'full': 900, 'stealth': 600, 'vuln': 900, 'udp': 600}.items():
            cmd, timeout = automation._compose_tool_command('nmap', 'example.test', profile)
            self.assertEqual(cmd[-1], profile)
            self.assertEqual(timeout, budget)

    def test_smb_profile_consistency(self):
        for profile, budget in {'quick': 60, 'shares': 135, 'users': 135, 'full': 255}.items():
            cmd, timeout = automation._compose_tool_command('enum4linux', 'example.test', profile)
            self.assertEqual(cmd[-1], profile)
            self.assertEqual(timeout, budget)

    def test_multiple_targets_are_individual_and_unique(self):
        targets = automation._split_job_targets(
            "example.test\ncrm.example.test, example.test;https://portal.example.test"
        )
        self.assertEqual(targets, [
            "example.test", "crm.example.test", "https://portal.example.test"
        ])

    def test_target_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            automation._split_job_targets("https://admin:secret@example.test")

    def test_dnsx_uses_host_resolution_not_bruteforce(self):
        cmd, _ = automation._compose_tool_command("dnsx", "example.test")
        self.assertIn("-l", cmd)
        self.assertNotIn("-d", cmd)
        self.assertNotIn("-w", cmd)

    def test_ffuf_produces_machine_readable_stdout(self):
        cmd, _ = automation._compose_tool_command("ffuf", "example.test")
        self.assertIn("-json", cmd)
        self.assertNotIn("-silent", cmd)
        self.assertIn("https://example.test/FUZZ", cmd)

    def test_nuclei_initial_profile_is_bounded_and_not_silent(self):
        cmd, budget = automation._compose_tool_command("nuclei", "example.test")
        self.assertLessEqual(budget, 240)
        self.assertNotIn("-silent", cmd)
        self.assertIn("-j", cmd)

    def test_unknown_profiles_rejected(self):
        with self.assertRaises(HTTPException):
            automation.validate_tool_profiles({'nmap': 'no-limit'})
        with self.assertRaises(HTTPException):
            automation.validate_tool_profiles({'unknown-tool': 'full'})


if __name__ == "__main__":
    unittest.main()
