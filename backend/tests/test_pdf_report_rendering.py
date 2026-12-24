"""Regression for PDF report text normalization and clean report generation."""
import unittest
from types import SimpleNamespace

from routers.reports import normalize_report_markdown, build_pdf


class PdfReportRegressionTests(unittest.TestCase):
    def test_regular_text_must_not_be_replaced_by_backreferences(self):
        cases = [
            "Audit Fabric",
            "Activos descubiertos",
            "Nmap detectó el puerto 443 abierto.",
            "Sin hallazgos demostrados.",
            "Servidor Microsoft IIS 7.5",
            "Título corto",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertEqual(normalize_report_markdown(text), text)
                self.assertNotIn(r"\\1", normalize_report_markdown(text))

    def test_markdown_converted_without_destroying_content(self):
        self.assertEqual(normalize_report_markdown("**Resumen** de **evidencias**"),
                         "Resumen de evidencias")
        self.assertEqual(normalize_report_markdown("### Recomendaciones\n- Actualizar\n- Verificar"),
                         "Recomendaciones\n• Actualizar\n• Verificar")

    def test_minimal_report_is_rendered_to_pdf(self):
        project = SimpleNamespace(name="Auditoria de prueba", client="Organizacion de prueba",
                                  status="active", scope="Laboratorio local")
        data = {
            "project": project, "vulns": [], "scans": [], "assets": [], "notes": [],
            "sev_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "status_counts": {"open": 0, "in_progress": 0, "resolved": 0, "accepted": 0},
            "total_vulns": 0, "total_scans": 0, "total_assets": 0,
        }
        pdf = build_pdf(data, "technical", {"include_frameworks": False})
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 2000)


if __name__ == "__main__":
    unittest.main()
