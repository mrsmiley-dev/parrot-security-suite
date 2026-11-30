import string
import unittest

from parrot_password.generator import generate_passphrase, generate_password


class GeneratorTests(unittest.TestCase):
    def test_passphrase_word_count_and_entropy(self):
        secret = generate_passphrase(6, "-")
        self.assertEqual(len(secret.value.split("-")), 6)
        self.assertGreater(secret.entropy_bits, 40)
        self.assertEqual(secret.mode, "passphrase")

    def test_passphrase_options(self):
        secret = generate_passphrase(4, ".", capitalize=True, add_number=True, add_symbol=True)
        self.assertIn(".", secret.value)
        self.assertTrue(any(char.isdigit() for char in secret.value))

    def test_password_length_and_classes(self):
        secret = generate_password(24)
        self.assertEqual(len(secret.value), 24)
        self.assertTrue(any(char in string.ascii_lowercase for char in secret.value))
        self.assertTrue(any(char in string.ascii_uppercase for char in secret.value))
        self.assertTrue(any(char in string.digits for char in secret.value))
        self.assertTrue(any(not char.isalnum() for char in secret.value))

    def test_ambiguous_characters_can_be_avoided(self):
        secret = generate_password(64, avoid_ambiguous=True)
        self.assertFalse(set(secret.value) & set("Il1O0o|`'\""))

    def test_invalid_lengths_are_rejected(self):
        with self.assertRaises(ValueError):
            generate_password(4)
        with self.assertRaises(ValueError):
            generate_passphrase(2)


if __name__ == "__main__":
    unittest.main()
