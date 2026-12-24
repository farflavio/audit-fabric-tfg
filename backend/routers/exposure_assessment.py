"""Evidence-based, non-intrusive exposure triage for published advisories.

Never call an endpoint vulnerable or exploit it based on its HTTP banner.
The checks below compare supplied inventory facts against vendor security
releases and return triage states, not proof of exploitability.
"""
import re
from typing import Optional
from pydantic import BaseModel, Field

PHP2SHELL = {
    "id": "PHP2Shell-2026",
    "vendor": "PHP",
    "product": "PHP",
    "cves": ["CVE-2026-109618", "CVE-2026-109619"],
    "fixed_upstream": {"8.2": (8, 2, 35), "8.3": (8, 3, 36),
                       "8.4": (8, 4, 27), "8.5": (8, 5, 12)},
    "references": [
        {"label": "PHP security advisory (2026-10-21)",
         "url": "https://www.php.net/archive/2026.php#2026-10-21-5",
         "type": "vendor_advisory"},
        {"label": "NVD CVE-2026-109618",
         "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-109618",
         "type": "vulnerability_database"},
        {"label": "NVD CVE-2026-109619",
         "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-109619",
         "type": "vulnerability_database"},
    ],
}

class SoftwareEvidence(BaseModel):
    product: str = Field(min_length=2, max_length=120)
    version: Optional[str] = Field(default=None, max_length=80)
    source_type: str = Field(default="banner", pattern="^(banner|authenticated_inventory|package_inventory|sbom|manual_verified)$")
    public_exposure: Optional[bool] = None
    vendor_backport_verified: Optional[bool] = None
    # Boolean evidence confirms an upstream release or vendor fix, not exploitability.
    fixed_patch_verified: Optional[bool] = None


def assess_php2shell(evidence: SoftwareEvidence) -> dict:
    product = evidence.product.lower().strip()
    matches_php = bool(re.search(r"(?<![a-z])php(?![a-z])", product))
    result = {
        "advisory": PHP2SHELL["id"], "cves": PHP2SHELL["cves"],
        "vendor_references": PHP2SHELL["references"],
        "product": evidence.product, "version": evidence.version,
        "evidence_source": evidence.source_type,
        "public_exposure": evidence.public_exposure,
        "state": "insufficient_evidence",
        "vulnerability_confirmed": False,
        "next_evidence": [],
    }
    if not matches_php:
        result["state"] = "not_applicable_product"
        result["next_evidence"] = ["Identificar el software del servidor con inventario del administrador."]
        return result
    version = (evidence.version or "").strip()
    version_match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    if not version_match:
        result["next_evidence"] = [
            "Recoger la versión exacta de PHP del inventario autenticado o gestor de paquetes.",
            "Comprobar el boletín de seguridad del proveedor y su estado de parches.",
        ]
        return result
    release = tuple(map(int, version_match.groups()))
    branch = f"{release[0]}.{release[1]}"
    fixed = PHP2SHELL["fixed_upstream"].get(branch)
    if fixed is None:
        result["state"] = "unsupported_or_unmapped_branch"
        result["next_evidence"] = [
            "Consultar el boletín del proveedor de esa rama y su política de soporte.",
            "Comprobar posibles correcciones retroportadas por la distribución.",
        ]
        return result
    result["fixed_upstream_version"] = ".".join(map(str, fixed))
    if evidence.fixed_patch_verified is True or evidence.vendor_backport_verified is True:
        result["state"] = "vendor_fix_reported_needs_verification"
        result["next_evidence"] = [
            "Conservar evidencia del paquete corregido, boletín del fabricante y proceso PHP efectivamente reiniciado.",
        ]
    elif release >= fixed:
        result["state"] = "upstream_fixed_version_reported"
        result["next_evidence"] = [
            "Confirmar que la versión instalada coincide con el proceso PHP en ejecución.",
        ]
    else:
        result["state"] = "potentially_affected_version"
        result["next_evidence"] = [
            "Confirmar versión y compilación con inventario autenticado.",
            "Revisar backports y boletín del fabricante.",
            "Determinar si el servicio PHP está expuesto directa o indirectamente.",
            "Aplicar corrección del proveedor y documentar nueva versión en ejecución.",
        ]
    if evidence.source_type == "banner":
        result["next_evidence"].insert(0, "La versión proviene de un banner: corroborarla localmente; podría estar ocultada o desactualizada.")
    result["interpretation"] = (
        "Evaluación orientativa por versión y evidencia administrativa; no se ejecutó una prueba intrusiva."
    )
    return result
