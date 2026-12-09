import csv
import tempfile
import unittest
from pathlib import Path

from export_manager import build_export_rows, write_accounts_csv, write_accounts_txt


class ExportManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.session = self.root / "sample.session"
        self.session.touch()
        self.key = str(self.session.resolve())
        self.records = {
            self.key: {
                "account_id": "123456789",
                "first_name": "Renat",
                "last_name": "Test",
                "username": "renat_test",
                "phone": "+79990000000",
                "status": "Активна",
                "created_unix": 1_000,
                "auth_count": 2,
                "last_checked": 2_000,
                "rotation_enabled": True,
                "registration_estimate": {
                    "status": "estimated",
                    "month_label": "примерно май 2021",
                    "range_start": "2021-03-01",
                    "range_end": "2021-07-01",
                    "confidence": "Оценка с заметной погрешностью",
                    "source": "Сторонний набор опорных точек",
                },
                # Secret-like fields must never enter an export.
                "api_hash": "SECRET_API_HASH",
                "password": "SECRET_PROXY_PASSWORD",
                "login_code": "12345",
            }
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_build_export_rows_includes_metadata_but_not_secrets(self):
        rows = build_export_rows([self.session], self.records, {self.key: "Proxy A"}, now=4_600)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["telegram_id"], "123456789")
        self.assertEqual(row["display_name"], "Renat Test")
        self.assertEqual(row["username"], "@renat_test")
        self.assertEqual(row["registration_estimate"], "примерно май 2021")
        self.assertEqual(row["proxy"], "Proxy A")
        self.assertEqual(row["authorization_age"], "1 ч 0 мин")
        self.assertEqual(row["until_24h"], "23 ч 0 мин")
        self.assertNotIn("phone", row)
        self.assertNotIn("api_hash", row)
        self.assertNotIn("password", row)
        self.assertNotIn("login_code", row)
        exported_values = set(row.values())
        for secret in ("+79990000000", "SECRET_API_HASH", "SECRET_PROXY_PASSWORD", "12345"):
            self.assertNotIn(secret, exported_values)

    def test_missing_record_is_exported_as_unchecked_not_as_active(self):
        rows = build_export_rows([self.session], {}, now=4_600)
        self.assertEqual(rows[0]["status"], "Не проверена")
        self.assertEqual(rows[0]["telegram_id"], "—")
        self.assertEqual(rows[0]["registration_estimate"], "Не определена")

    def test_csv_is_utf8_bom_semicolon_delimited_and_formula_safe(self):
        row = build_export_rows([self.session], self.records, now=4_600)[0]
        row["username"] = "=HYPERLINK(\"https://example.invalid\")"
        output = self.root / "accounts.csv"
        write_accounts_csv(output, [row])
        raw = output.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        with output.open("r", encoding="utf-8-sig", newline="") as handle:
            parsed = list(csv.reader(handle, delimiter=";"))
        self.assertEqual(len(parsed), 2)
        username_index = parsed[0].index("Username")
        self.assertTrue(parsed[1][username_index].startswith("'="))
        self.assertNotIn("SECRET_API_HASH", raw.decode("utf-8-sig"))
        self.assertNotIn("+79990000000", raw.decode("utf-8-sig"))

    def test_txt_export_is_human_readable_and_contains_no_sensitive_fields(self):
        row = build_export_rows([self.session], self.records, now=4_600)[0]
        output = self.root / "accounts.txt"
        write_accounts_txt(output, [row])
        text = output.read_text(encoding="utf-8-sig")
        self.assertIn("Telegram ID: 123456789", text)
        self.assertIn("Username: @renat_test", text)
        self.assertIn("Файл сессии: sample.session", text)
        self.assertNotIn("+79990000000", text)
        self.assertNotIn("SECRET_API_HASH", text)

    def test_exports_write_atomically_and_overwrite_existing_file(self):
        output = self.root / "accounts.txt"
        output.write_text("old", encoding="utf-8")
        rows = build_export_rows([self.session], self.records, now=4_600)
        write_accounts_txt(output, rows)
        self.assertIn("ЭКСПОРТ АККАУНТОВ", output.read_text(encoding="utf-8-sig"))
        self.assertFalse(output.with_name(output.name + ".renat-export.tmp").exists())


if __name__ == "__main__":
    unittest.main()
