"""Parse a Makefile into rules, variable assignments and recipe lines.

This is not a full GNU make parser: it reads the structure a reviewer needs
(which recipe line belongs to which target, what variables are set, which
targets are declared .PHONY) and leaves expansion to make itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Set, Tuple


@dataclass
class RecipeLine:
    command: str
    line: int
    target: str = ""


@dataclass
class Rule:
    targets: List[str]
    prerequisites: List[str]
    line: int


@dataclass
class Assignment:
    name: str
    operator: str
    value: str
    line: int


@dataclass
class Makefile:
    rules: List[Rule] = field(default_factory=list)
    recipes: List[RecipeLine] = field(default_factory=list)
    assignments: List[Assignment] = field(default_factory=list)
    phony: Set[str] = field(default_factory=set)
    # lines indented with spaces that make cannot read as a recipe
    stray_lines: List[Tuple[int, str]] = field(default_factory=list)


ASSIGNMENT_RE = re.compile(
    r"^\s*(?:(?:export|override)\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*(\?=|::=|:=|\+=|!=|=)\s*(.*)$"
)
RULE_RE = re.compile(r"^\s*([^\s:=#][^:=]*?)\s*:(?!=)(.*)$")
DIRECTIVE_RE = re.compile(
    r"^\s*(-?include|sinclude|define|endef|ifdef|ifndef|ifeq|ifneq|else|endif|vpath|unexport)\b(.*)$"
)


def logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash continuations, keeping the line number where each starts."""
    lines: List[Tuple[int, str]] = []
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not buffer:
            start = number
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += raw
        lines.append((start, buffer))
        buffer = ""
    if buffer:
        lines.append((start, buffer))
    return lines


def parse(text: str) -> Makefile:
    result = Makefile()
    current: List[str] = []
    in_define = False

    for number, line in logical_lines(text):
        if in_define:
            if line.strip().startswith("endef"):
                in_define = False
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("\t"):
            command = line.strip()
            result.recipes.append(
                RecipeLine(command=command, line=number, target=current[0] if current else "")
            )
            continue

        directive = DIRECTIVE_RE.match(line)
        if directive:
            if directive.group(1) == "define":
                in_define = True
            continue

        assignment = ASSIGNMENT_RE.match(line)
        if assignment:
            result.assignments.append(
                Assignment(
                    name=assignment.group(1),
                    operator=assignment.group(2),
                    value=assignment.group(3).strip(),
                    line=number,
                )
            )
            continue

        rule = RULE_RE.match(line)
        if rule:
            targets = rule.group(1).split()
            prerequisites = rule.group(2).split()
            if targets == [".PHONY"]:
                result.phony.update(prerequisites)
            else:
                result.rules.append(
                    Rule(targets=targets, prerequisites=prerequisites, line=number)
                )
            current = targets
            continue

        if line.startswith(" "):
            result.stray_lines.append((number, line))

    return result
