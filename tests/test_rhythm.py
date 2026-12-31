"""Tests for the rhythm envelope (paradox_gate/rhythm.py)."""

import math
import unittest

from paradox_gate import RhythmEnvelope


class TestReleaseTime(unittest.TestCase):
    def test_rounds_up_to_grid(self):
        env = RhythmEnvelope(5.0)
        self.assertEqual(env.release_time(7.0), 10.0)
        self.assertEqual(env.release_time(10.0), 10.0)
        self.assertEqual(env.release_time(0.0), 0.0)


class TestCapacity(unittest.TestCase):
    def test_capacity_is_log2_of_slots(self):
        env = RhythmEnvelope(5.0, window_seconds=60.0)
        self.assertAlmostEqual(env.capacity_bits_per_action(), math.log2(12))

    def test_grid_equals_window_is_zero(self):
        env = RhythmEnvelope(60.0, window_seconds=60.0)
        self.assertEqual(env.capacity_bits_per_action(), 0.0)

    def test_coarser_grid_shrinks_capacity(self):
        fine = RhythmEnvelope(5.0, window_seconds=60.0)
        coarse = RhythmEnvelope(15.0, window_seconds=60.0)
        self.assertLess(coarse.capacity_bits_per_action(),
                        fine.capacity_bits_per_action())


class TestCollapse(unittest.TestCase):
    def test_close_timestamps_share_a_slot(self):
        env = RhythmEnvelope(5.0)
        a, b = 7.0, 7.1  # 0.1s apart, inside one grid cell
        self.assertEqual(env.release_time(a), env.release_time(b))

    def test_collapse_report_counts(self):
        env = RhythmEnvelope(5.0, window_seconds=60.0)
        report = env.collapse_report([7.0, 7.1, 22.0])
        self.assertEqual(report["actions"], 3)
        self.assertEqual(report["slots_used"], 2)
        self.assertEqual(report["max_signals_collapsed"], 2)
        self.assertAlmostEqual(report["capacity_bits_per_action"],
                                 math.log2(12))


class TestValidation(unittest.TestCase):
    def test_invalid_grid_and_window_raise(self):
        with self.assertRaises(ValueError):
            RhythmEnvelope(0.0)
        with self.assertRaises(ValueError):
            RhythmEnvelope(-5.0)
        with self.assertRaises(ValueError):
            RhythmEnvelope(10.0, window_seconds=5.0)


class TestQuantize(unittest.TestCase):
    def test_preserves_order_and_count(self):
        env = RhythmEnvelope(5.0)
        stamps = [1.0, 7.0, 7.1, 30.0, 44.9]
        out = env.quantize(stamps)
        self.assertEqual(len(out), len(stamps))
        self.assertEqual(out, [5.0, 10.0, 10.0, 30.0, 45.0])
        self.assertEqual(out, sorted(out))


if __name__ == "__main__":
    unittest.main()
