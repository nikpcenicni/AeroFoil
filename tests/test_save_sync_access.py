import unittest
from unittest.mock import patch


_IMPORT_ERROR = None
flask_app = None
_resolve_save_sync_user = None
delete_save_api = None
upload_save_api = None
try:
    from app.app import app as flask_app
    from app.app import _resolve_save_sync_user
    from app.app import delete_save_api
    from app.app import upload_save_api
except ModuleNotFoundError as exc:
    _IMPORT_ERROR = exc


class _FakeSaveUser:
    def __init__(
        self,
        *,
        username="example-user",
        authenticated=True,
        frozen=False,
        frozen_message="",
        shop_access=True,
        backup_access=True,
    ):
        self.user = username
        self.is_authenticated = authenticated
        self.frozen = frozen
        self.frozen_message = frozen_message
        self.shop_access = shop_access
        self.backup_access = backup_access
        self.password = "stored-password-hash"

    def has_shop_access(self):
        return bool(self.shop_access) and not bool(self.frozen)


class SaveSyncAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _IMPORT_ERROR is not None:
            raise unittest.SkipTest(f"Missing dependency for save sync tests: {_IMPORT_ERROR}")

    def test_resolve_save_sync_user_rejects_frozen_authenticated_session(self):
        fake_user = _FakeSaveUser(frozen=True, frozen_message="Account frozen by admin.")

        with flask_app.test_request_context("/api/saves/delete/0100B6E012EBE000", method="DELETE"):
            with patch("app.app.current_user", fake_user):
                user, error, status = _resolve_save_sync_user()

        self.assertIsNone(user)
        self.assertEqual(error, "Account frozen by admin.")
        self.assertEqual(status, 403)

    def test_resolve_save_sync_user_requires_shop_access_for_authenticated_session(self):
        fake_user = _FakeSaveUser(shop_access=False, backup_access=True)

        with flask_app.test_request_context("/api/saves/delete/0100B6E012EBE000", method="DELETE"):
            with patch("app.app.current_user", fake_user):
                user, error, status = _resolve_save_sync_user()

        self.assertIsNone(user)
        self.assertEqual(error, 'User "example-user" does not have access to the shop.')
        self.assertEqual(status, 403)

    def test_resolve_save_sync_user_requires_backup_access_for_authenticated_session(self):
        fake_user = _FakeSaveUser(shop_access=True, backup_access=False)

        with flask_app.test_request_context("/api/saves/delete/0100B6E012EBE000", method="DELETE"):
            with patch("app.app.current_user", fake_user):
                user, error, status = _resolve_save_sync_user()

        self.assertIsNone(user)
        self.assertEqual(error, "Backup access is required for save sync.")
        self.assertEqual(status, 403)

    def test_resolve_save_sync_user_accepts_basic_auth_when_session_is_not_authenticated(self):
        session_user = _FakeSaveUser(authenticated=False)
        stored_user = _FakeSaveUser(username="basic-user", authenticated=False, shop_access=True, backup_access=True)
        auth_result = {"ok": True, "user": stored_user, "credential": None, "error": "", "status": 200, "reason": "ok"}

        with flask_app.test_request_context(
            "/api/saves/delete/0100B6E012EBE000",
            method="DELETE",
            headers={"Authorization": "Basic YmFzaWMtdXNlcjpzZWNyZXQ="},
        ):
            with (
                patch("app.app.current_user", session_user),
                patch("app.app.authenticate_basic_request", return_value=auth_result) as auth_mock,
            ):
                user, error, status = _resolve_save_sync_user()

        self.assertIs(user, stored_user)
        self.assertIsNone(error)
        self.assertIsNone(status)
        self.assertEqual(auth_mock.call_args.kwargs.get("required_scope"), "backup")

    def test_resolve_save_sync_user_maps_bad_credentials_to_generic_error(self):
        session_user = _FakeSaveUser(authenticated=False)
        auth_result = {"ok": False, "user": None, "credential": None, "error": 'Unknown user "x".', "status": 401, "reason": "unknown_user"}

        with flask_app.test_request_context(
            "/api/saves/delete/0100B6E012EBE000",
            method="DELETE",
            headers={"Authorization": "Basic YmFzaWMtdXNlcjpzZWNyZXQ="},
        ):
            with (
                patch("app.app.current_user", session_user),
                patch("app.app.authenticate_basic_request", return_value=auth_result),
            ):
                user, error, status = _resolve_save_sync_user()

        self.assertIsNone(user)
        self.assertEqual(error, "Invalid save sync credentials.")
        self.assertEqual(status, 401)

    def test_resolve_save_sync_user_rejects_app_password_without_backup_scope(self):
        session_user = _FakeSaveUser(authenticated=False)
        stored_user = _FakeSaveUser(username="basic-user", authenticated=False)
        auth_result = {"ok": False, "user": stored_user, "credential": object(), "error": "", "status": 403, "reason": "scope"}

        with flask_app.test_request_context(
            "/api/saves/delete/0100B6E012EBE000",
            method="DELETE",
            headers={"Authorization": "Basic YmFzaWMtdXNlcjpzZWNyZXQ="},
        ):
            with (
                patch("app.app.current_user", session_user),
                patch("app.app.authenticate_basic_request", return_value=auth_result),
            ):
                user, error, status = _resolve_save_sync_user()

        self.assertIsNone(user)
        self.assertEqual(status, 403)
        self.assertIn("save sync", error)

    def test_delete_save_api_returns_403_for_frozen_authenticated_session(self):
        fake_user = _FakeSaveUser(frozen=True, frozen_message="Account is frozen.")

        with flask_app.test_request_context("/api/saves/delete/0100B6E012EBE000", method="DELETE"):
            with patch("app.app.current_user", fake_user):
                response, status_code = delete_save_api("0100B6E012EBE000")

        self.assertEqual(status_code, 403)
        self.assertEqual(response.get_json()["message"], "Account is frozen.")

    def test_upload_save_api_returns_403_for_frozen_authenticated_session(self):
        fake_user = _FakeSaveUser(frozen=True, frozen_message="Account is frozen.")

        with flask_app.test_request_context("/api/saves/upload/0100B6E012EBE000", method="POST"):
            with patch("app.app.current_user", fake_user):
                response, status_code = upload_save_api("0100B6E012EBE000")

        self.assertEqual(status_code, 403)
        self.assertEqual(response.get_json()["message"], "Account is frozen.")

    def test_upload_save_api_rejects_missing_file(self):
        fake_user = _FakeSaveUser(shop_access=True, backup_access=True)

        with flask_app.test_request_context("/api/saves/upload/0100B6E012EBE000", method="POST"):
            with patch("app.app.current_user", fake_user):
                response, status_code = upload_save_api("0100B6E012EBE000")

        self.assertEqual(status_code, 400)
        self.assertEqual(response.get_json()["message"], "No save archive provided.")


if __name__ == "__main__":
    unittest.main()
