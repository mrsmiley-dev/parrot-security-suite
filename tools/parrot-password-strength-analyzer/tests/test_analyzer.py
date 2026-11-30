import unittest

from parrot_password.analyzer import Policy, Severity, analyze_password


class AnalyzerTests(unittest.TestCase):
    def test_common_password_is_critical(self):
        analysis = analyze_password("P@ssw0rd123")
        self.assertEqual(analysis.score, 0)
        self.assertTrue(any(item.id == "PWD-001" and item.severity == Severity.CRITICAL for item in analysis.findings))

    def test_long_random_password_is_strong(self):
        analysis = analyze_password("vQ7#tL2!zR9@wM4$")
        self.assertGreaterEqual(analysis.score, 3)
        self.assertGreater(analysis.entropy_bits, 60)
        self.assertFalse(any(item.id == "PWD-001" for item in analysis.findings))

    def test_patterns_are_detected(self):
        analysis = analyze_password("abcd1234aaaa")
        ids = {item.id for item in analysis.findings}
        self.assertIn("PWD-004", ids)
        self.assertIn("PWD-006", ids)

    def test_personal_terms_are_detected(self):
        analysis = analyze_password("judea-Secure-2026!", Policy(avoid_terms=("judea",)))
        self.assertTrue(any(item.id == "PWD-002" for item in analysis.findings))
        self.assertFalse(analysis.policy_passed)

    def test_policy_requirements(self):
        analysis = analyze_password("alllowercaseonly", Policy(min_length=16, require_upper=True, require_digit=True, require_symbol=True))
        self.assertFalse(analysis.policy_passed)
        self.assertGreaterEqual(len(analysis.policy_violations), 3)

    def test_password_value_is_not_serialized(self):
        secret = "SuperSecret-Test-123!"
        analysis = analyze_password(secret)
        self.assertNotIn(secret, str(analysis.to_dict()))

    def test_crack_times_are_present(self):
        analysis = analyze_password("correct-horse-battery-staple-9!")
        self.assertEqual(len(analysis.crack_times), 4)


if __name__ == "__main__":
    unittest.main()
