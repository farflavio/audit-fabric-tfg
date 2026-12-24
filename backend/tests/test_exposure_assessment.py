"""PHP2Shell exposure triage: vendor versions are leads, not exploit proof."""
import unittest
from routers.exposure_assessment import SoftwareEvidence, assess_php2shell

class AdvisoryExposureTests(unittest.TestCase):
    def test_unpatched_upstream_release_is_only_potentially_affected(self):
        result = assess_php2shell(SoftwareEvidence(
            product="PHP", version="8.4.26",
            source_type="authenticated_inventory", public_exposure=True
        ))
        self.assertEqual(result["state"], "potentially_affected_version")
        self.assertFalse(result["vulnerability_confirmed"])
        self.assertEqual(result["fixed_upstream_version"], "8.4.27")
        self.assertEqual(len(result["cves"]), 2)
        self.assertTrue(result["vendor_references"])

    def test_fixed_upstream_release_is_not_claimed_exploit_proof(self):
        result = assess_php2shell(SoftwareEvidence(product="PHP", version="8.4.27"))
        self.assertEqual(result["state"], "upstream_fixed_version_reported")
        self.assertFalse(result["vulnerability_confirmed"])

    def test_backport_requires_vendor_evidence(self):
        result = assess_php2shell(SoftwareEvidence(
            product="PHP", version="8.2.34", vendor_backport_verified=True
        ))
        self.assertEqual(result["state"], "vendor_fix_reported_needs_verification")

    def test_banner_without_version_is_inconclusive(self):
        result = assess_php2shell(SoftwareEvidence(product="PHP", source_type="banner"))
        self.assertEqual(result["state"], "insufficient_evidence")

    def test_unknown_branch_is_not_guessed(self):
        result = assess_php2shell(SoftwareEvidence(product="PHP", version="8.1.34"))
        self.assertEqual(result["state"], "unsupported_or_unmapped_branch")

    def test_unrelated_software_is_not_php(self):
        result = assess_php2shell(SoftwareEvidence(product="OpenSSH", version="9.4.0"))
        self.assertEqual(result["state"], "not_applicable_product")


if __name__ == "__main__":
    unittest.main()
