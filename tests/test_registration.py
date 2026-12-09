import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import registration


class RegistrationEstimateTests(unittest.TestCase):
    def test_dataset_contains_anchors_through_2026(self):
        points = registration.load_anchor_points()
        self.assertGreaterEqual(len(points), 200)
        self.assertEqual(points, tuple(sorted(points, key=lambda x: x[0])))
        self.assertTrue(all(point[0] > 0 for point in points))
        self.assertGreaterEqual(max(point[1].year for point in points), 2026)

    def test_estimates_id_inside_reference_range_with_uncertainty(self):
        result = registration.estimate_registration_date("8000000000")
        self.assertEqual(result["status"], "estimated")
        self.assertTrue(result["estimated_date"].startswith("2025-"))
        self.assertLessEqual(result["range_start"], result["estimated_date"])
        self.assertGreaterEqual(result["range_end"], result["estimated_date"])
        self.assertIn(result["confidence_code"], {"medium", "low", "very_low"})
        self.assertIn("не подтверждал", result["message"])

    def test_known_anchor_is_marked_as_third_party_anchor_not_official(self):
        result = registration.estimate_registration_date("2768409")
        self.assertEqual(result["status"], "anchor")
        self.assertEqual(result["estimated_date"], "2013-11-01")
        self.assertIn("не официальная", result["message"])
        formatted = registration.format_registration_result(result)
        self.assertIn("опорная точка", formatted)
        self.assertNotIn("около около", formatted)

    def test_estimate_format_is_clear_and_does_not_repeat_approximation_words(self):
        result = registration.estimate_registration_date("8000000000")
        formatted = registration.format_registration_result(result)
        self.assertTrue(formatted.startswith("примерно "))
        self.assertIn("·", formatted)
        self.assertNotIn("≈ примерно", formatted)

    def test_out_of_range_ids_are_not_extrapolated(self):
        result = registration.estimate_registration_date("9000000000")
        self.assertEqual(result["status"], "out_of_range")
        self.assertIn("Экстраполяция отключена", result["message"])

    def test_invalid_non_user_ids_are_rejected(self):
        for value in ("", "abc", "-100123", "0", str(2**60)):
            with self.subTest(value=value):
                self.assertEqual(registration.estimate_registration_date(value)["status"], "invalid")

    def test_local_estimator_is_deterministic(self):
        first = registration.estimate_registration_date("7000000000")
        second = registration.estimate_registration_date("7000000000")
        self.assertEqual(first, second)

    def test_temporary_dataset_with_too_few_points_returns_error(self):
        with TemporaryDirectory() as temp_dir:
            data_file = Path(temp_dir) / "anchors.json"
            data_file.write_text(json.dumps([[1, "2020-01-01"], [2, "2020-02-01"]]), encoding="utf-8")
            result = registration.estimate_registration_date("1", data_file)
            self.assertEqual(result["status"], "error")

    def test_dataset_load_skips_malformed_rows(self):
        with TemporaryDirectory() as temp_dir:
            data_file = Path(temp_dir) / "anchors.json"
            rows = [[1, "2019-01-01"], [2, "2019-02-01"], [3, "2019-03-01"], [4, "2019-04-01"],
                    [5, "2019-05-01"], [6, "2019-06-01"], [7, "2019-07-01"], [8, "2019-08-01"],
                    ["bad", "not-a-date"], [-1, "2019-09-01"]]
            data_file.write_text(json.dumps(rows), encoding="utf-8")
            points = registration.load_anchor_points(str(data_file.resolve()))
            self.assertEqual(len(points), 8)
            self.assertTrue(all(item[0] > 0 for item in points))


if __name__ == "__main__":
    unittest.main()
