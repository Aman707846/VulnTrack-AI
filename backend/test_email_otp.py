import unittest

from backend.app.services.email_service import (
    generate_otp_code,
    hash_otp_code,
    validate_real_email,
    verify_otp_hash,
)


class EmailOtpServiceTests(unittest.TestCase):
    def test_valid_gmail_is_accepted_and_normalized(self) -> None:
        self.assertEqual(validate_real_email("  Aman.Shah@Gmail.com "), "aman.shah@gmail.com")

    def test_disposable_and_invalid_emails_are_rejected(self) -> None:
        for bad in ("not-an-email", "user@mailinator.com", "test@tempmail.com", "abc@example.com"):
            with self.assertRaises(ValueError):
                validate_real_email(bad)

    def test_otp_generation_and_hmac_verification(self) -> None:
        code = generate_otp_code()
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())
        hashed = hash_otp_code("user@gmail.com", "register", code)
        self.assertTrue(verify_otp_hash("user@gmail.com", "register", code, hashed))
        self.assertFalse(verify_otp_hash("user@gmail.com", "password_reset", code, hashed))
        self.assertFalse(verify_otp_hash("user@gmail.com", "register", "000000", hashed))


if __name__ == "__main__":
    unittest.main()
