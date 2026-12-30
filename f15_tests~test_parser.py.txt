import unittest

from makevet.parser import logical_lines, parse


class LogicalLineTests(unittest.TestCase):
    def test_plain_lines_keep_numbers(self):
        lines = logical_lines("a\n\nb")
        self.assertEqual(lines, [(1, "a"), (2, ""), (3, "b")])

    def test_backslash_joins_lines(self):
        lines = logical_lines("target: dep \\\n  more\nnext: x")
        self.assertEqual(lines[0], (1, "target: dep    more"))
        self.assertEqual(lines[1], (3, "next: x"))

    def test_trailing_backslash_at_end(self):
        self.assertEqual(logical_lines("echo a \\")[0][0], 1)


class ParseTests(unittest.TestCase):
    def test_rule_with_prerequisites(self):
        parsed = parse("build: src/main.c\n")
        self.assertEqual(len(parsed.rules), 1)
        self.assertEqual(parsed.rules[0].targets, ["build"])
        self.assertEqual(parsed.rules[0].prerequisites, ["src/main.c"])

    def test_recipe_belongs_to_target(self):
        parsed = parse("build: dep\n\techo hi\n\tcc -o build main.c\n")
        self.assertEqual([r.target for r in parsed.recipes], ["build", "build"])
        self.assertEqual(parsed.recipes[0].command, "echo hi")
        self.assertEqual(parsed.recipes[1].line, 3)

    def test_phony_is_not_a_rule(self):
        parsed = parse(".PHONY: clean test\nclean:\n\trm -rf build\n")
        self.assertEqual(parsed.phony, {"clean", "test"})
        self.assertEqual([r.targets for r in parsed.rules], [["clean"]])

    def test_assignment_operators(self):
        parsed = parse("A = 1\nB := 2\nC ?= 3\nD += 4\nE != echo hi\n")
        self.assertEqual([a.name for a in parsed.assignments], ["A", "B", "C", "D", "E"])
        self.assertEqual([a.operator for a in parsed.assignments], ["=", ":=", "?=", "+=", "!="])

    def test_exported_assignment(self):
        parsed = parse("export CFLAGS = -O2\noverride VERSION := 1.0\n")
        self.assertEqual([a.name for a in parsed.assignments], ["CFLAGS", "VERSION"])

    def test_define_block_is_skipped(self):
        parsed = parse("define TEMPLATE\n\techo $(1)\nendef\nall: \n\techo ok\n")
        self.assertEqual(len(parsed.recipes), 1)
        self.assertEqual(parsed.recipes[0].command, "echo ok")

    def test_comments_and_blank_lines(self):
        parsed = parse("# comment\n\nbuild:\n\t# inside\n\techo hi\n")
        self.assertEqual(len(parsed.recipes), 1)

    def test_space_indented_recipe_is_stray(self):
        parsed = parse("build:\n    echo hi\n")
        self.assertEqual(len(parsed.recipes), 0)
        self.assertEqual(parsed.stray_lines[0][0], 2)

    def test_space_indented_rule_is_valid(self):
        parsed = parse("  build: dep\n")
        self.assertEqual(len(parsed.rules), 1)
        self.assertEqual(parsed.stray_lines, [])

    def test_multiple_targets(self):
        parsed = parse("clean distclean:\n\trm -rf dist\n")
        self.assertEqual(parsed.rules[0].targets, ["clean", "distclean"])

    def test_conditional_directive_ignored(self):
        parsed = parse("ifeq ($(DEBUG),1)\nCFLAGS += -g\nendif\n")
        self.assertEqual([a.name for a in parsed.assignments], ["CFLAGS"])

    def test_continuation_in_recipe(self):
        parsed = parse("fetch:\n\tcurl -fsSL \\\n\t  https://example.com/a -o a\n")
        self.assertEqual(len(parsed.recipes), 1)
        self.assertIn("https://example.com/a", parsed.recipes[0].command)


if __name__ == "__main__":
    unittest.main()
