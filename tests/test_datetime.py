import unittest
from datetime import datetime, timedelta, timezone

from analysis.rule_engine import parse_datetime


class ParseDatetimeTests(unittest.TestCase):
    def setUp(self):
        self.local_tz = timezone(timedelta(hours=8))

    def test_naive_datetime_is_treated_as_local_time(self):
        value = datetime(2026, 11, 30, 10, 0, 0)
        self.assertEqual(parse_datetime(value, self.local_tz), value)

    def test_iso_offset_is_converted_to_local_time(self):
        result = parse_datetime("2026-11-30T02:00:00+00:00", self.local_tz)
        self.assertEqual(result, datetime(2026, 11, 30, 10, 0, 0))

    def test_z_suffix_is_converted_to_local_time(self):
        result = parse_datetime("2026-11-30T02:00:00Z", self.local_tz)
        self.assertEqual(result, datetime(2026, 11, 30, 10, 0, 0))

    def test_aware_datetime_object_is_converted(self):
        value = datetime(2026, 11, 30, 2, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(
            parse_datetime(value, self.local_tz),
            datetime(2026, 11, 30, 10, 0, 0)
        )

    def test_invalid_datetime_returns_none(self):
        self.assertIsNone(parse_datetime("not-a-date", self.local_tz))


if __name__ == "__main__":
    unittest.main()
