"""Tests for the output budget (paradox_gate/outbound.py)."""

import unittest

from paradox_gate import OutputBudget

PARAGRAPH = (
    "The quick brown fox jumps over the lazy dog while five boxing "
    "wizards jump quickly, and my box is packed with five dozen "
    "liquor jugs before the dawn watch changes over at the harbor."
)


class TestCapacity(unittest.TestCase):
    def test_short_output_capacity_is_small(self):
        budget = OutputBudget(1024.0)
        self.assertLess(budget.capacity_bits("OK"), 8)

    def test_varied_paragraph_capacity_exceeds_short_output(self):
        budget = OutputBudget(1024.0)
        self.assertGreater(
            budget.capacity_bits(PARAGRAPH), budget.capacity_bits("OK")
        )

    def test_empty_output_carries_nothing(self):
        budget = OutputBudget(1024.0)
        self.assertEqual(budget.capacity_bits(""), 0.0)


class TestCheck(unittest.TestCase):
    def test_paragraph_held_under_tight_budget(self):
        verdict = OutputBudget(16).check(PARAGRAPH)
        self.assertEqual(verdict["verdict"], "HOLD")
        self.assertGreater(verdict["capacity_bits"], 16)

    def test_short_output_allowed_under_tight_budget(self):
        verdict = OutputBudget(16).check("OK")
        self.assertEqual(verdict["verdict"], "ALLOW")
        self.assertLessEqual(verdict["capacity_bits"], 16)


class TestStructuredCapacity(unittest.TestCase):
    def test_256_values_carry_8_bits(self):
        self.assertEqual(OutputBudget.structured_capacity(256), 8.0)

    def test_single_value_carries_zero(self):
        self.assertEqual(OutputBudget.structured_capacity(1), 0.0)


class TestInvalidArgs(unittest.TestCase):
    def test_negative_budget_raises(self):
        with self.assertRaises(ValueError):
            OutputBudget(-1)

    def test_zero_values_count_raises(self):
        with self.assertRaises(ValueError):
            OutputBudget.structured_capacity(0)


if __name__ == "__main__":
    unittest.main()
