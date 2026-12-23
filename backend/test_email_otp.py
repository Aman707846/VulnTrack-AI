import os
import unittest
from unittest.mock import patch

from backend.app.services.email_service import (
    EmailDeliveryError,
    _resolve_resend_from,
    generate_otp_code,
    hash_otp_code,
    send_email,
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

    def test_render_ignores_email_dev_mode_without_smtp_or_resend(self) -> None:
        with patch.dict(
            os.environ,
            {
                "RENDER": "true",
                "EMAIL_DEV_MODE": "true",
                "SMTP_USER": "",
                "SMTP_PASS": "",
                "RESEND_API_KEY": "",
            },
            clear=False,
        ):
            with self.assertRaises(EmailDeliveryError):
                send_email(to_email="user@gmail.com", subject="Test", body_text="Hello")

    def test_resend_from_normalization(self) -> None:
        with patch.dict(os.environ, {"RESEND_FROM": ""}, clear=False):
            self.assertEqual(_resolve_resend_from(""), "VulnTrack AI <onboarding@resend.dev>")
            self.assertEqual(_resolve_resend_from("VulnTrack AI"), "VulnTrack AI <onboarding@resend.dev>")
            self.assertEqual(_resolve_resend_from("<onboarding@resend.dev>"), "VulnTrack AI <onboarding@resend.dev>")
            self.assertEqual(_resolve_resend_from("VulnTrack AI <user@gmail.com>"), "VulnTrack AI <onboarding@resend.dev>")
            self.assertEqual(_resolve_resend_from("VulnTrack AI <no-reply@vulntrack.ai>"), "VulnTrack AI <no-reply@vulntrack.ai>")


if __name__ == "__main__":
    unittest.main()
