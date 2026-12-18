import os
import unittest
from unittest.mock import patch

from backend.app.services.google_oauth import (
    GoogleOAuthConfigError,
    build_google_authorize_url,
    create_oauth_exchange_token,
    create_oauth_state_token,
    get_google_oauth_config,
    verify_oauth_exchange_token,
    verify_oauth_state_token,
)


class GoogleOAuthTests(unittest.TestCase):
    def test_missing_google_env_raises_config_error(self) -> None:
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "", "GOOGLE_CLIENT_SECRET": ""}, clear=False):
            with self.assertRaises(GoogleOAuthConfigError):
                get_google_oauth_config()

    def test_state_and_exchange_tokens_round_trip(self) -> None:
        state = create_oauth_state_token(frontend_origin="http://localhost:3000")
        state_claims = verify_oauth_state_token(state)
        self.assertEqual(state_claims["frontend_origin"], "http://localhost:3000")

        exchange = create_oauth_exchange_token(user_id=42, email="user@gmail.com")
        exchange_claims = verify_oauth_exchange_token(exchange)
        self.assertEqual(exchange_claims["sub"], "42")
        self.assertEqual(exchange_claims["email"], "user@gmail.com")

    def test_authorize_url_contains_required_oauth_params(self) -> None:
        url = build_google_authorize_url(
            client_id="cid-123",
            redirect_uri="https://vulntrack-ai-gg4l.onrender.com/auth/google/callback",
            state="state-xyz",
        )
        self.assertIn("client_id=cid-123", url)
        self.assertIn("scope=openid+email+profile", url)
        self.assertIn("state=state-xyz", url)

    def test_redirect_uri_forces_https_on_render_proxy(self) -> None:
        from types import SimpleNamespace
        from backend.app.services.google_oauth import resolve_google_redirect_uri

        fake_request = SimpleNamespace(
            headers={"x-forwarded-proto": "https"},
            url_for=lambda _: "http://vulntrack-ai-gg4l.onrender.com/auth/google/callback",
        )
        with patch.dict(os.environ, {"GOOGLE_REDIRECT_URI": "", "RENDER_EXTERNAL_URL": ""}, clear=False):
            self.assertEqual(
                resolve_google_redirect_uri(fake_request),
                "https://vulntrack-ai-gg4l.onrender.com/auth/google/callback",
            )

        with patch.dict(
            os.environ,
            {"GOOGLE_REDIRECT_URI": "", "RENDER_EXTERNAL_URL": "https://vulntrack-ai-gg4l.onrender.com/"},
            clear=False,
        ):
            self.assertEqual(
                resolve_google_redirect_uri(fake_request),
                "https://vulntrack-ai-gg4l.onrender.com/auth/google/callback",
            )


if __name__ == "__main__":
    unittest.main()
