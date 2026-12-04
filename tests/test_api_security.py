import io
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import bcrypt
import httpx
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import main
from database.models import Base


class ApiSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        db_path = self.tmp.name + "/test.db"
        engine = create_engine("sqlite:///" + db_path, connect_args={"check_same_thread": False})
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        db_scope = patch.object(main, "SessionLocal", sessionmaker(bind=engine))
        db_scope.start()
        self.addCleanup(db_scope.stop)
        self.test_password = "synthetic-password-for-test"
        test_env = patch.dict(os.environ, {
            "APP_ENV": "test",
            "REQUIRE_API_KEY": "true",
            "API_KEY_SECRET": "synthetic-api-key-not-for-production",
            "ADMIN_SESSION_SECRET": "synthetic-admin-session-secret-not-for-production",
            "ADMIN_PASS_HASH": bcrypt.hashpw(self.test_password.encode(), bcrypt.gensalt(4)).decode(),
        })
        test_env.start()
        self.addCleanup(test_env.stop)
        self.client = TestClient(main.app)
        self.addCleanup(self.client.close)
        self.headers = {"x-api-key": os.environ["API_KEY_SECRET"]}

    def test_production_disallows_unconfigured_client_auth(self):
        with patch.dict(os.environ, {"APP_ENV": "production", "API_KEY_SECRET": "", "REQUIRE_API_KEY": "false"}):
            response = self.client.get("/api/v1/stats")
        self.assertEqual(response.status_code, 503)

    def test_admin_requires_separate_secret(self):
        with patch.dict(os.environ, {"ADMIN_SESSION_SECRET": os.environ["API_KEY_SECRET"]}):
            response = self.client.post("/api/v1/master/login", headers=self.headers, json={"password": self.test_password})
        self.assertEqual(response.status_code, 503)

    def test_master_login_logout_revokes_server_session(self):
        login = self.client.post("/api/v1/master/login", headers=self.headers, json={"password": self.test_password})
        self.assertEqual(login.status_code, 200)
        token_headers = {**self.headers, "x-master-session": login.json()["token"]}
        self.assertEqual(self.client.get("/api/v1/master/session", headers=token_headers).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/master/logout", headers=token_headers).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/master/session", headers=token_headers).status_code, 401)

    def test_master_rejects_missing_password_hash(self):
        with patch.dict(os.environ, {"ADMIN_PASS_HASH": "", "ADMIN_PASS_FALLBACK": self.test_password}):
            response = self.client.post("/api/v1/master/login", headers=self.headers, json={"password": self.test_password})
        self.assertEqual(response.status_code, 503)

    def test_rate_budget_is_persisted(self):
        for _ in range(5):
            response = self.client.post("/api/v1/master/login", headers=self.headers, json={"password": "wrong-synthetic-value"})
            self.assertEqual(response.status_code, 401)
        response = self.client.post("/api/v1/master/login", headers=self.headers, json={"password": self.test_password})
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response.headers)

    def test_password_check_accepts_only_a_prefix(self):
        with patch.object(main, "_password_range", new_callable=AsyncMock) as upstream:
            upstream.return_value = "A" * 35 + ":1"
            response = self.client.post("/api/v1/check-password", headers=self.headers, json={"prefix": "ABCDE"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"status": "success", "suffixes": upstream.return_value})
            self.assertEqual(response.headers["cache-control"], "no-store")
            upstream.assert_awaited_once_with("ABCDE")
        with patch.object(main, "_password_range", new_callable=AsyncMock) as upstream:
            response = self.client.post("/api/v1/check-password", headers=self.headers,
                                        json={"prefix": "ABCDE", "password": self.test_password})
            self.assertEqual(response.status_code, 422)
            self.assertNotIn(self.test_password, response.text)
            upstream.assert_not_called()

    def test_password_check_outage_is_inconclusive(self):
        with patch.object(main, "_password_range", new_callable=AsyncMock) as upstream:
            upstream.side_effect = httpx.ConnectError("synthetic network error")
            response = self.client.post("/api/v1/check-password", headers=self.headers, json={"prefix": "ABCDE"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("breached", response.json())
        self.assertNotIn("synthetic network error", response.text)

    def test_upload_body_cap_is_enforced_before_file_processing(self):
        with patch.object(main, "MAX_PUBLIC_UPLOAD_BYTES", 32), patch.object(main, "MAX_FORM_OVERHEAD", 0):
            with patch.object(main, "analisar_arquivo_ia", new_callable=AsyncMock) as analyze:
                response = self.client.post("/api/v1/analyze-file", headers=self.headers,
                                            files={"file": ("test.txt", b"sample text", "text/plain")})
        self.assertEqual(response.status_code, 413)
        analyze.assert_not_called()

    def test_upload_validation_accepts_matching_jpeg(self):
        photo = io.BytesIO()
        Image.new("RGB", (3, 4)).save(photo, "JPEG")
        with patch.object(main, "analisar_arquivo_ia", new_callable=AsyncMock) as analyze:
            analyze.return_value = "**Veredito:** ALERTA"
            response = self.client.post("/api/v1/analyze-file", headers=self.headers,
                                        files={"file": ("private-synthetic-name.jpg", photo.getvalue(), "image/jpeg")})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("private-synthetic-name", str(analyze.call_args))

    def test_upload_validation_rejects_unsupported_format(self):
        response = self.client.post("/api/v1/analyze-file", headers=self.headers,
                                    files={"file": ("test.txt", b"sample text", "text/plain")})
        self.assertEqual(response.status_code, 415)


if __name__ == "__main__":
    unittest.main()
