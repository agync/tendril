"""Tests for the split of the workspace tests."""

import importlib
import unittest

shard = importlib.import_module("test-shard")


class TestShard(unittest.TestCase):
    names = [*shard.WEIGHTS, "new_one", "new_two", "new_three"]

    def test_every_program_is_in_one_part(self):
        for parts in (1, 2, 3):
            with self.subTest(parts=parts):
                shards = shard.split(self.names, parts)
                self.assertEqual(sorted(sum(shards, [])), sorted(self.names))
                self.assertTrue(all(shards))

    def test_the_split_does_not_depend_on_the_order(self):
        self.assertEqual(shard.split(self.names, 2), shard.split(self.names[::-1], 2))

    def test_only_the_first_part_has_the_unit_and_doc_tests(self):
        first = sum(shard.commands(["a"], 1, ["--all-features"]), [])
        second = sum(shard.commands(["b"], 2, ["--all-features"]), [])
        for option in ("--lib", "--bins", "--examples", "--doc"):
            self.assertIn(option, first)
            self.assertNotIn(option, second)

    def test_an_empty_part_does_not_run_everything(self):
        self.assertEqual(shard.commands([], 2, []), [])

    def test_all_members_with_the_same_program_name_count_once(self):
        def package(name, enabled=True):
            target = {"name": "same", "kind": ["test"], "test": enabled}
            return {"id": name, "targets": [target]}

        metadata = {"workspace_members": ["a", "b"], "packages": [package("a"), package("b"), package("c")]}
        self.assertEqual(shard.test_programs(metadata), ["same"])
