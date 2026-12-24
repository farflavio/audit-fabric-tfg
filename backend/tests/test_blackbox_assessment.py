"""Non-intrusive black-box analyzer contract tests (no live network calls)."""
import unittest
import os
import tempfile
from types import SimpleNamespace

os.environ.setdefault("AUDITFABRIC_AUTOMATION_UPLOAD_ROOT", tempfile.mkdtemp(prefix="af-blackbox-tests-"))
from routers.blackbox_assessment import assess_edge_evidence, BLACKBOX_ANALYST_POLICY
from routers.ai_router import AI_SYSTEM_PROMPTS, build_system_prompt
from routers.automation import _ai_analysis_context


class BlackBoxAssessmentTests(unittest.TestCase):
    def test_cloudflare_edge_is_not_assigned_to_origin(self):
        analysis = assess_edge_evidence([
            {"herramienta": "httpx", "estado": "ok",
             "evidencia_resumida": "server: cloudflare; cf-ray: test-value"},
            {"herramienta": "nmap", "estado": "ok",
             "evidencia_resumida": "443/tcp open https"},
        ])
        self.assertIn("cloudflare", analysis["edge_indicators"])
        self.assertEqual(analysis["edge_assessment"], "indicated_unverified")
        self.assertEqual(analysis["origin_visibility"], "not_verified")
        self.assertEqual(analysis["coverage_status"], "limited_blackbox")

    def test_timeout_or_error_does_not_create_cloudflare_fact(self):
        analysis = assess_edge_evidence([
            {"herramienta": "whatweb", "estado": "timeout",
             "evidencia_resumida": "cloudflare (unverified error text)"}
        ])
        self.assertEqual(analysis["edge_indicators"], [])
        self.assertEqual(analysis["coverage_status"], "incomplete")
        self.assertEqual(analysis["origin_visibility"], "not_verified")

    def test_no_edge_signal_is_not_proof_of_direct_origin(self):
        analysis = assess_edge_evidence([
            {"herramienta": "httpx", "estado": "ok", "evidencia_resumida": "HTTP/2 200"}
        ])
        self.assertEqual(analysis["edge_assessment"], "not_established")
        self.assertEqual(analysis["origin_visibility"], "not_verified")

    def test_custom_prompt_composes_with_mandatory_policy(self):
        custom = "Analizar cobertura, referencias y evidencias en español."
        prompt = build_system_prompt({"mode": "pentest", "system_prompt_custom": custom})
        self.assertTrue(prompt.startswith(custom))
        self.assertIn("no realizar evasión", prompt)
        self.assertIn("RoE", prompt)
        self.assertNotIn("\\\\n", prompt)

    def test_default_prompt_remains_visible_and_safe(self):
        prompt = build_system_prompt({"mode": "pentest", "system_prompt_custom": ""})
        self.assertIn("auditoría técnica supervisada", prompt)
        self.assertIn("CDN", prompt)
        self.assertIn("RoE", prompt)

    def test_prompts_rule_out_bypass_and_false_positives(self):
        for prompt in (BLACKBOX_ANALYST_POLICY, AI_SYSTEM_PROMPTS["pentest"],
                       AI_SYSTEM_PROMPTS["defensive"]):
            with self.subTest(prompt=prompt[:20]):
                self.assertIn("CDN", prompt)
                self.assertIn("evidencia", prompt.lower())
                self.assertIn("RoE", prompt)
        self.assertIn("no realizar evasión", BLACKBOX_ANALYST_POLICY)

    def test_delegated_summary_contains_coverage_limits(self):
        job = SimpleNamespace(target_value="sample.example.test", target_type="domain")
        run = SimpleNamespace(target_value="sample.example.test", status="partial",
                              tools_executed=[
                                  {"tool": "whatweb", "status": "ok",
                                   "summary": "Cloudflare / proxy"},
                                  {"tool": "nuclei", "status": "timeout",
                                   "summary": "deadline exceeded"},
                              ])
        summary = _ai_analysis_context(job, run)
        self.assertEqual(summary["blackbox_assessment"]["coverage_status"], "incomplete")
        self.assertEqual(summary["blackbox_assessment"]["incomplete_executions"], 1)
        self.assertEqual(summary["blackbox_assessment"]["origin_visibility"], "not_verified")


if __name__ == "__main__":
    unittest.main()
