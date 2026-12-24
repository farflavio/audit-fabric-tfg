# Changelog

## 2.1.0 — 2026-11-05

### MVP cerrado

- MVP integrado con Nmap, Nuclei y OWASP ZAP.
- Guardrails por alcance y Rules of Engagement antes de pruebas activas.
- Persistencia de scans, activos, hallazgos y alertas por proyecto.
- Proof Engine V0–V4 con pasos, evidencia sanitizada, SHA-256 y revisión humana.
- Creación automática de expedientes Proof: Nmap → V1; Nuclei/ZAP → V0.
- Backfill idempotente para hallazgos históricos del MVP.
- Trazabilidad scan → hallazgo → validación mediante `audit_trace_links`.
- Eliminación automática de triggers heredados que referenciaban `tfg_trace_links`.
- CI de backend, regresión de política/RoE y build frontend.
- Despliegue y diagnóstico remoto controlado mediante runner autoalojado.
- Smoke tests de API health, OpenAPI MVP y SPA.
- Documentación de cierre y criterios de aceptación en `docs/CIERRE_MVP.md`.

### Compatibilidad

- Las instalaciones migradas pueden conservar nombres físicos históricos de volúmenes Docker para preservar los datos.
- OpenVAS, BloodHound y Ollama permanecen como servicios complementarios y no bloquean la aceptación del MVP.
