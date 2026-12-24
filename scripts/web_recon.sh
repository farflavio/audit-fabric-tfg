#!/bin/bash
# web_recon.sh - Reconocimiento web defensivo y evidencia para informes
# Uso: ./web_recon.sh <url>

URL="$1"

python3 - "$URL" <<'PYEOF'
import json
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

raw_url = sys.argv[1].strip() if len(sys.argv) > 1 else ""

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Content-Security-Policy",
    "Referrer-Policy",
    "Permissions-Policy",
]
CDN_HEADERS = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "cf-request-id": "Cloudflare",
    "server-timing": "CDN/Edge",
    "x-cache": "Cache/CDN",
    "x-amz-cf-pop": "Amazon CloudFront",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-served-by": "Fastly/Varnish",
    "x-akamai-transformed": "Akamai",
    "x-sucuri-id": "Sucuri",
}
WAF_HINTS = ["cloudflare", "sucuri", "akamai", "imperva", "incapsula", "fastly", "cloudfront", "awswaf", "barracuda", "f5", "big-ip"]


def normalize_url(value):
    if not value:
        return ""
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    return value


def add_unique(items, item):
    key = json.dumps(item, sort_keys=True, ensure_ascii=False)
    if key not in {json.dumps(i, sort_keys=True, ensure_ascii=False) for i in items}:
        items.append(item)


def detect_tech(headers, body_sample):
    tech = []
    h_str = json.dumps(headers, ensure_ascii=False).lower()
    body = (body_sample or "").lower()
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        add_unique(tech, {"name": server, "category": "server"})
    if powered:
        add_unique(tech, {"name": powered, "category": "framework/language"})
    for name, needle, category in [
        ("Cloudflare", "cloudflare", "cdn/waf"),
        ("Amazon CloudFront", "cloudfront", "cdn"),
        ("Akamai", "akamai", "cdn/waf"),
        ("Fastly", "fastly", "cdn"),
        ("Sucuri", "sucuri", "waf"),
        ("WordPress", "wp-content", "cms"),
        ("Drupal", "drupal", "cms"),
        ("Laravel", "laravel", "framework"),
        ("React", "react", "frontend"),
        ("Next.js", "next", "frontend"),
    ]:
        if needle in h_str or needle in body:
            add_unique(tech, {"name": name, "category": category})
    return tech


def dns_lookup(host):
    ips = set()
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            if family in {socket.AF_INET, socket.AF_INET6}:
                ips.add(sockaddr[0])
    except Exception:
        pass
    return sorted(ips)


def tls_info(host, port):
    info = {"enabled": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                info.update({
                    "enabled": True,
                    "version": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                    "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName"),
                    "subject": dict(x[0] for x in cert.get("subject", [])).get("commonName"),
                    "not_after": cert.get("notAfter"),
                    "san_count": len(cert.get("subjectAltName", []) or []),
                })
    except Exception as exc:
        info["error"] = str(exc)
    return info


def run_optional(cmd, timeout):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except FileNotFoundError:
        return {"missing": True, "stdout": "", "stderr": ""}
    except Exception as exc:
        return {"error": str(exc), "stdout": "", "stderr": ""}


url = normalize_url(raw_url)
parsed = urllib.parse.urlparse(url)
host = parsed.hostname or ""
port = parsed.port or (443 if parsed.scheme == "https" else 80)

results = {
    "url": url,
    "host": host,
    "resolved_ips": dns_lookup(host) if host else [],
    "headers": {},
    "cookies": [],
    "tech": [],
    "status_code": None,
    "final_url": None,
    "server": None,
    "cdn": {"detected": False, "providers": [], "signals": []},
    "waf": {"suspected": False, "signals": []},
    "tls": tls_info(host, port) if host and parsed.scheme == "https" else {"enabled": False},
    "findings": [],
    "recommendations": [],
    "missing_security_headers": [],
    "nikto_findings": [],
    "limitations": [],
}

if not url or not host:
    print(json.dumps({"status": "error", "error": "URL objetivo invalida", "results": results}, ensure_ascii=False))
    sys.exit(0)

try:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 AuditFabric/1.0 Defensive-Web-Recon",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })
    # No seguir redirecciones de un objetivo autorizado a hosts que no
    # necesariamente están cubiertos por las reglas de engagement.
    class InScopeOnlyRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            parsed_new = urllib.parse.urlparse(newurl)
            if parsed_new.hostname != host:
                return None
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx), InScopeOnlyRedirect()
    )
    resp = opener.open(req, timeout=12)
    body = resp.read(262144).decode("utf-8", errors="replace")
    headers = {k.lower(): v for k, v in dict(resp.headers).items()}
    results["status_code"] = resp.status
    results["final_url"] = resp.geturl()
    # No persistir tokens de sesión de Set-Cookie en hallazgos o informes.
    results["headers"] = {k: ("[REDACTADO]" if k == "set-cookie" else v)
                          for k, v in headers.items()}
    results["server"] = headers.get("server", "")
    cookies = resp.headers.get_all("Set-Cookie") or []
    results["cookies"] = [
        cookie.partition("=")[0] + "=[REDACTADO]" +
        ((";" + cookie.split(";", 1)[1]) if ";" in cookie else "")
        for cookie in cookies if "=" in cookie
    ]

    for header, provider in CDN_HEADERS.items():
        value = headers.get(header)
        if value:
            results["cdn"]["detected"] = True
            if provider not in results["cdn"]["providers"]:
                results["cdn"]["providers"].append(provider)
            results["cdn"]["signals"].append({"header": header, "value": value[:180], "provider": provider})

    combined = (json.dumps(headers, ensure_ascii=False) + " " + body[:5000]).lower()
    for hint in WAF_HINTS:
        if hint in combined:
            results["waf"]["suspected"] = True
            if hint not in results["waf"]["signals"]:
                results["waf"]["signals"].append(hint)

    results["tech"] = detect_tech(headers, body[:20000])

    header_keys = {k.lower() for k in headers}
    for sh in SECURITY_HEADERS:
        if sh.lower() not in header_keys:
            results["missing_security_headers"].append(sh)
            results["findings"].append({
                "type": "missing_header",
                "severity": "medium" if sh in {"Content-Security-Policy", "Strict-Transport-Security"} else "low",
                "detail": f"Header de seguridad ausente: {sh}",
            })

    for cookie in results["cookies"][:12]:
        lc = cookie.lower()
        if "secure" not in lc:
            results["findings"].append({"type": "cookie_flag", "severity": "medium", "detail": "Cookie sin flag Secure"})
        if "httponly" not in lc:
            results["findings"].append({"type": "cookie_flag", "severity": "low", "detail": "Cookie sin flag HttpOnly"})
        if "samesite" not in lc:
            results["findings"].append({"type": "cookie_flag", "severity": "low", "detail": "Cookie sin atributo SameSite"})

except urllib.error.HTTPError as exc:
    headers = {k.lower(): v for k, v in dict(exc.headers).items()}
    results["status_code"] = exc.code
    results["headers"] = {k: ("[REDACTADO]" if k == "set-cookie" else v)
                          for k, v in headers.items()}
    results["server"] = headers.get("server", "")
    if exc.code in (301, 302, 303, 307, 308):
        results["limitations"].append(
            "La redirección no fue seguida fuera del host autorizado."
        )
    else:
        results["error"] = f"HTTP {exc.code}: {exc.reason}"
except Exception as exc:
    results["error"] = str(exc)

if results["cdn"]["detected"] or results["waf"]["suspected"]:
    results["limitations"].append("El dominio esta detras de CDN/WAF; los escaneos de puertos al dominio reflejan el edge/CDN, no necesariamente el servidor de origen.")
    results["recommendations"].append("Usar evidencia HTTP/TLS/DNS, Shodan historico, CT logs, subdominios y configuracion del proveedor para representar exposicion sin intentar evadir el CDN.")
    results["recommendations"].append("Validar que el origen no sea accesible directo por IP fuera de Cloudflare solo si el alcance/RoE lo autoriza explicitamente.")
else:
    results["recommendations"].append("Complementar con Nmap sobre IP/host autorizado para confirmar puertos y banners reales.")

if results["missing_security_headers"]:
    results["recommendations"].append("Agregar o endurecer cabeceras de seguridad faltantes segun el contexto de la aplicacion.")
if results["tls"].get("enabled"):
    results["recommendations"].append("Adjuntar certificado/TLS observado como evidencia de superficie publica actual.")

nikto = {"missing": True}
if results.get("status_code") is not None:
    nikto = run_optional(["nikto", "-h", url, "-Format", "txt", "-maxtime", "60"], timeout=90)
    if not nikto.get("missing"):
        findings_raw = [line.strip() for line in (nikto.get("stdout") or "").splitlines() if line.strip().startswith("+")]
        results["nikto_findings"] = findings_raw[:25]
    if nikto.get("error") or (nikto.get("returncode") not in (None, 0, 1)):
        results["limitations"].append("Nikto no completó la comprobación opcional: resultado HTTP/TLS conservado con revisión pendiente.")
if results.get("tls", {}).get("error"):
    results["limitations"].append("La comprobación TLS de confianza/certificado devolvió un error: ver detalles.")
if results.get("status_code") is None:
    status = "error"
elif results.get("error") or nikto.get("error") or nikto.get("returncode") not in (None, 0, 1):
    status = "partial"
else:
    status = "ok"
print(json.dumps({"status": status, "results": results, "error": results.get("error") if status == "error" else None}, ensure_ascii=False))
PYEOF
