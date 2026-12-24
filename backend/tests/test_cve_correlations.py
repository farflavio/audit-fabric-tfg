"""CVE candidate correlation contracts. No external requests are made."""
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException
from routers.cve import search_cves


class CveCorrelationContracts(unittest.IsolatedAsyncioTestCase):
    async def test_never_send_target_ip_to_nvd(self):
        with self.assertRaises(HTTPException) as error:
            await search_cves("192.0.2.10", current_user=SimpleNamespace())
        self.assertEqual(error.exception.status_code, 422)

    async def test_nvd_rate_limit_does_not_become_zero_cves(self):
        response = SimpleNamespace(status_code=429)
        client = MagicMock()
        client.get = AsyncMock(return_value=response)
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=client)
        context.__aexit__ = AsyncMock(return_value=False)
        with patch("routers.cve.httpx.AsyncClient", return_value=context):
            with self.assertRaises(HTTPException) as error:
                await search_cves("Microsoft Internet Information Services 7.5",
                                  current_user=SimpleNamespace())
        self.assertEqual(error.exception.status_code, 503)

    async def test_broadened_product_lookup_preserves_uncertainty(self):
        response_empty = SimpleNamespace(status_code=200,
            json=lambda: {"totalResults": 0, "vulnerabilities": []})
        response_match = SimpleNamespace(status_code=200,
            json=lambda: {"totalResults": 1, "vulnerabilities": [{
                "cve": {"id": "CVE-2020-12345", "descriptions": [
                    {"lang": "en", "value": "Synthetic test description"}], "metrics": {}}
            }]})
        client = MagicMock()
        client.get = AsyncMock(side_effect=[response_empty, response_match])
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=client)
        context.__aexit__ = AsyncMock(return_value=False)
        with patch("routers.cve.httpx.AsyncClient", return_value=context), \
             patch("routers.cve.first_epss_for_cves", new=AsyncMock(return_value={})):
            result = await search_cves("Microsoft Internet Information Services 7.5",
                                       current_user=SimpleNamespace())
        self.assertEqual(result["query_used"], "IIS")
        self.assertEqual(result["search_strategy"], "broadened_product")
        self.assertEqual(result["results"][0]["source"], "NIST NVD")
        self.assertEqual(result["results"][0]["correlation_status"], "candidate_unverified")
        self.assertEqual(client.get.await_count, 2)

    async def test_classification_is_not_sent_as_product_query(self):
        with self.assertRaises(HTTPException) as error:
            await search_cves("CWE-937", current_user=SimpleNamespace())
        self.assertEqual(error.exception.status_code, 422)

    async def test_empty_valid_nvd_response_is_unverified_not_clean(self):
        response = SimpleNamespace(
            status_code=200,
            json=lambda: {"totalResults": 0, "vulnerabilities": []},
        )
        client = MagicMock()
        client.get = AsyncMock(return_value=response)
        context = MagicMock()
        context.__aenter__ = AsyncMock(return_value=client)
        context.__aexit__ = AsyncMock(return_value=False)
        with patch("routers.cve.httpx.AsyncClient", return_value=context), \
             patch("routers.cve.first_epss_for_cves", new=AsyncMock(return_value={})):
            data = await search_cves("OpenSSH 9.2", current_user=SimpleNamespace())
        self.assertEqual(data["results"], [])
        self.assertEqual(data["correlation_status"], "unverified_candidates")
        self.assertIn("no confirma", data["limitation"])


if __name__ == "__main__":
    unittest.main()
