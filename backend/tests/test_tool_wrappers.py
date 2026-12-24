"""Pruebas locales de wrappers, sin actividad de red ni herramientas reales."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="auditfabric-wrap-test-")
        self.addCleanup(self.temp.cleanup)
        self.bin = Path(self.temp.name)
        self.env = {**os.environ, "PATH": f"{self.bin}:{os.environ.get('PATH', '')}"}

    def command(self, name, script):
        command = self.bin / name
        command.write_text("#!/usr/bin/env bash\n" + script)
        command.chmod(0o755)

    def run_wrapper(self, name, *args):
        proc = subprocess.run(
            ["bash", str(SCRIPTS / name), *args],
            env=self.env, capture_output=True, text=True, timeout=12,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[:500])
        return json.loads(proc.stdout)

    def test_nmap_parses_valid_xml_without_network(self):
        self.command("nmap", """cat <<'XML'
<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="127.0.0.1"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
</ports></host></nmaprun>
XML
""")
        response = self.run_wrapper("nmap_scan.sh", "example.test", "full")
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["scan_summary"]["ports_open"], 1)
        self.assertEqual(response["profile"], "full")

    def test_nmap_does_not_mask_scanner_failure(self):
        self.command("nmap", 'echo "Scanner failed" >&2\nexit 7\n')
        response = self.run_wrapper("nmap_scan.sh", "example.test", "quick")
        self.assertEqual(response["status"], "error")
        self.assertEqual(response["returncode"], 7)

    def test_smb_profile_is_forwarded_to_wrapper(self):
        self.command("enum4linux-ng", 'echo "OS: Test host"\n')
        response = self.run_wrapper("enum4linux_wrap.sh", "example.test", "quick")
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["source"], "enum4linux-ng")
        self.assertEqual(response["profile"], "quick")

    def test_smb_scanner_failure_is_not_ok(self):
        self.command("enum4linux-ng", 'echo "Authentication denied" >&2\nexit 9\n')
        response = self.run_wrapper("enum4linux_wrap.sh", "example.test", "shares")
        self.assertEqual(response["status"], "error")
        self.assertEqual(response["returncode"], 9)

    def test_whatweb_parse_and_failure(self):
        self.command("whatweb", """for arg in "$@"; do
  case "$arg" in
    --log-json=*) file="${arg#--log-json=}"; printf '%s' '[{"target":"example.test","http_status":200,"plugins":{"HTTPServer":{"version":["1.0"]}}}]' > "$file" ;;
  esac
done
""")
        response = self.run_wrapper("whatweb_wrap.sh", "example.test")
        self.assertEqual(response["status"], "ok")
        self.assertEqual(response["results"][0]["http_status"], 200)
        self.command("whatweb", 'echo "bad" >&2\nexit 8\n')
        failed = self.run_wrapper("whatweb_wrap.sh", "example.test")
        self.assertEqual(failed["status"], "error")
        self.assertEqual(failed["returncode"], 8)

    def test_subdomains_generated_but_unresolved_are_not_discovered_assets(self):
        self.command("subfinder", 'echo "observed.example.test"\n')
        self.command("dig", '''case "$*" in
          *www.example.test*) echo "198.51.100.17" ;;
          *observed.example.test*) echo "198.51.100.22" ;;
          *) exit 0 ;;
        esac
''')
        result = self.run_wrapper("subdomain_enum.sh", "example.test")
        self.assertEqual(result["status"], "ok")
        names = {item["subdomain"] for item in result["subdomains"]}
        self.assertIn("www.example.test", names)
        self.assertIn("observed.example.test", names)
        self.assertNotIn("vpn.example.test", names)
        self.assertTrue(all(item["resolved"] for item in result["subdomains"]))

    def test_web_recon_redacts_cookies_and_does_not_follow_off_host_redirect(self):
        """Usa un servicio HTTP exclusivo de loopback, nunca servicios externos."""
        class LocalServer(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://out-of-scope.example.test/admin")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "session=FAKE_SENSITIVE_VALUE; Secure; HttpOnly")
                self.end_headers()
                self.wfile.write(b"<html>Test fixture</html>")

            def log_message(self, format, *args):
                pass

        service = ThreadingHTTPServer(("127.0.0.1", 0), LocalServer)
        thread = Thread(target=service.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{service.server_port}"
            result = self.run_wrapper("web_recon.sh", url + "/")
            serialized = json.dumps(result)
            self.assertNotIn("FAKE_SENSITIVE_VALUE", serialized)
            self.assertIn("[REDACTADO]", serialized)
            self.assertEqual(result["results"]["status_code"], 200)

            redirect = self.run_wrapper("web_recon.sh", url + "/redirect")
            self.assertEqual(redirect["results"]["status_code"], 302)
            self.assertIn("redirección no fue seguida",
                          " ".join(redirect["results"]["limitations"]))
        finally:
            service.shutdown()
            service.server_close()
            thread.join(timeout=2)

    def test_crtsh_rejects_invalid_domain_without_network(self):
        response = self.run_wrapper("crtsh_wrap.sh", "bad domain")
        self.assertEqual(response["status"], "error")

    def test_mailsec_valid_dmarc_is_not_reported_missing(self):
        self.command("dig", """last="${!#}"
case "$last" in
  _dmarc.example.test) echo '"v=DMARC1; p=reject"' ;;
  _mta-sts.example.test) echo '"v=STSv1; id=2026"' ;;
  _smtp._tls.example.test) echo '"v=TLSRPTv1; rua=mailto:reports@example.test"' ;;
  example.test)
    if [[ "$*" == *" TXT "* ]]; then
      echo '"v=spf1 -all"'
    fi
    ;;
esac
""")
        response = self.run_wrapper("mailsec_check.sh", "example.test")
        self.assertEqual(response["status"], "ok")
        self.assertFalse(any("DMARC no publicado" in x["title"] for x in response["findings"]))
        self.assertFalse(any("SPF no publicado" in x["title"] for x in response["findings"]))

    def test_mailsec_dns_failure_does_not_invent_missing_records(self):
        self.command("dig", """echo "DNS unavailable" >&2
exit 9
""")
        response = self.run_wrapper("mailsec_check.sh", "example.test")
        self.assertEqual(response["status"], "partial")
        self.assertEqual(response["findings"], [])
        self.assertGreater(len(response["errors"]), 0)

    def test_banner_connection_error_is_not_ok(self):
        response = self.run_wrapper("banner_grab.sh", "127.0.0.1", "0", "1")
        self.assertEqual(response["status"], "error")


if __name__ == "__main__":
    unittest.main()
