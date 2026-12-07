import unittest
from pathlib import Path

from grandguard import analyze_routine, load_csv

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "routine_sample.csv"


class RoutineTests(unittest.TestCase):
    def setUp(self):
        self.report = analyze_routine(load_csv(str(SAMPLE)))

    def test_normal_weeks_raise_no_alerts(self):
        self.assertEqual([d for d in self.report.deviations if d.date <= "2026-11-21"], [])

    def test_decline_is_detected_on_first_day(self):
        first_day = {d.metric for d in self.report.deviations if d.date == "2026-11-22"}
        self.assertTrue({"screen_minutes", "steps"} <= first_day)

    def test_family_alert_for_sustained_change(self):
        self.assertEqual(self.report.sustained[0], "2026-11-22")
        self.assertEqual(len(self.report.sustained), 7)

    def test_steady_routine_is_quiet(self):
        rows = [
            {"date": f"2026-01-{d:02d}", "screen_minutes": 100 + d % 3 * 5, "steps": 5000 - d % 4 * 100}
            for d in range(1, 31)
        ]
        report = analyze_routine(rows)
        self.assertEqual(report.deviations, [])
        self.assertEqual(report.sustained, [])

    def test_render_mentions_alert(self):
        self.assertIn("ALERTA FAMILIAR", self.report.render("es"))
        self.assertIn("FAMILY ALERT", self.report.render("en"))


if __name__ == "__main__":
    unittest.main()
