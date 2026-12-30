"""Rules for makevet. Each rule inspects a parsed Makefile."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List

from .parser import Makefile, parse

RULE_SEVERITY: Dict[str, str] = {
    "pipe-to-shell": "high",
    "secret-literal": "high",
    "credential-in-url": "high",
    "dangerous-rm": "high",
    "force-push": "high",
    "chmod-world-writable": "medium",
    "tls-verification-off": "medium",
    "http-url": "medium",
    "sudo-usage": "medium",
    "docker-privileged": "medium",
    "missing-separator": "medium",
    "missing-phony": "low",
    "recursive-make": "low",
    "ignore-errors": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    context: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "context": self.context,
        }


def _finding(rule: str, line: int, message: str, context: str = "") -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, line=line, context=context)


PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b"
)
CREDENTIAL_URL = re.compile(r"https?://[^\s/:'\"@]+:[^\s/@'\"]+@")
DANGEROUS_RM = re.compile(
    r"\brm\s+(?:-{1,2}[A-Za-z-]+\s+)*(?:--\s+)?[\"']?(?:/|/\*|~|~/|\$HOME|\$\{HOME\})[\"']?(?=\s|$|;|&&|\|)"
)
FORCE_PUSH = re.compile(r"\bgit\s+push\b")
FORCE_FLAG = re.compile(r"(?:^|\s)(?:--force|-f)(?=\s|$)")
FORCE_WITH_LEASE = re.compile(r"--force-with-lease\b")
SECRET_NAME = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential)"
)
VAR_REFERENCE = re.compile(r"^\s*(?:\$[({][^)}]*[)}]|\$[A-Za-z_]|$)")
TLS_OFF = [
    re.compile(r"\bcurl\b[^|;]*?\s(?:-k|--insecure)(?=\s|$)"),
    re.compile(r"\bwget\b[^|;]*--no-check-certificate\b"),
    re.compile(r"sslVerify\s*=\s*false", re.IGNORECASE),
    re.compile(r"GIT_SSL_NO_VERIFY\s*=\s*(?:1|true)\b", re.IGNORECASE),
    re.compile(r"\bpip[0-9.]*\s+install\b[^|;]*--trusted-host\b"),
    re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0\b"),
]
HTTP_URL = re.compile(
    r"http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|www\.w3\.org|json-schema\.org|schemas\.)[:/])"
)
SUDO = re.compile(r"(?<![\w-])sudo\s")
DOCKER_RUN = re.compile(r"\bdocker(?:\s+compose)?\s+run\b")
PRIVILEGED = re.compile(r"(?:^|\s)--privileged(?=\s|$)")
RECURSIVE_MAKE = re.compile(r"(?<!\$\()(?<!\$\{)\b(?:g?make)\b")
IGNORE_ERRORS = re.compile(r"^-\s*(?:rm|curl|wget|chmod|git)\b")

PHONY_CANDIDATES = {
    "all", "clean", "test", "tests", "install", "build", "dist", "docs",
    "lint", "check", "deploy", "run", "fmt", "format", "help",
}


def _secret_literal(name: str, value: str) -> bool:
    if not SECRET_NAME.search(name):
        return False
    value = value.strip()
    if not value or VAR_REFERENCE.match(value):
        return False
    return True


def _mask_url(text: str) -> str:
    return CREDENTIAL_URL.sub(lambda m: m.group(0).split("//", 1)[0] + "//<credentials>@", text)


def _world_writable(command: str) -> bool:
    if not re.search(r"\bchmod\b", command):
        return False
    if re.search(r"\b[0-7]?777\b", command):
        return True
    return bool(re.search(r"\bchmod\s+(?:-\S+\s+)*(?:a|o|ugo)\+[rwxXst]*w", command))


def analyse(parsed: Makefile) -> List[Finding]:
    findings: List[Finding] = []

    for line, text in parsed.stray_lines:
        findings.append(
            _finding(
                "missing-separator",
                line,
                "recipe line is indented with spaces; make needs a tab",
                text.strip(),
            )
        )

    for assignment in parsed.assignments:
        if _secret_literal(assignment.name, assignment.value):
            findings.append(
                _finding(
                    "secret-literal",
                    assignment.line,
                    f"{assignment.name} holds a literal secret; read it from the environment instead",
                    f"{assignment.name} {assignment.operator} ...",
                )
            )
        if CREDENTIAL_URL.search(assignment.value):
            findings.append(
                _finding(
                    "credential-in-url",
                    assignment.line,
                    "URL embeds a user name and password",
                    f"{assignment.name} = {_mask_url(assignment.value)}",
                )
            )
        if HTTP_URL.search(assignment.value):
            findings.append(
                _finding(
                    "http-url",
                    assignment.line,
                    "plain http URL; downloads and requests can be tampered with",
                    f"{assignment.name} = {assignment.value}",
                )
            )

    for recipe in parsed.recipes:
        command = recipe.command

        if PIPE_TO_SHELL.search(command):
            findings.append(
                _finding(
                    "pipe-to-shell",
                    recipe.line,
                    "downloads and pipes straight into a shell",
                    command,
                )
            )

        if CREDENTIAL_URL.search(command):
            findings.append(
                _finding(
                    "credential-in-url",
                    recipe.line,
                    "URL embeds a user name and password",
                    _mask_url(command),
                )
            )

        if DANGEROUS_RM.search(command):
            findings.append(
                _finding(
                    "dangerous-rm",
                    recipe.line,
                    "recursive delete aimed at the filesystem root or home directory",
                    command,
                )
            )

        if FORCE_PUSH.search(command) and FORCE_FLAG.search(command) and not FORCE_WITH_LEASE.search(command):
            findings.append(
                _finding(
                    "force-push",
                    recipe.line,
                    "git push --force rewrites shared history",
                    command,
                )
            )

        if _world_writable(command):
            findings.append(
                _finding(
                    "chmod-world-writable",
                    recipe.line,
                    "chmod makes files writable by every user",
                    command,
                )
            )

        if any(pattern.search(command) for pattern in TLS_OFF):
            findings.append(
                _finding(
                    "tls-verification-off",
                    recipe.line,
                    "TLS certificate verification is disabled",
                    command,
                )
            )

        if HTTP_URL.search(command):
            findings.append(
                _finding(
                    "http-url",
                    recipe.line,
                    "plain http URL; downloads and requests can be tampered with",
                    command,
                )
            )

        if SUDO.search(command):
            findings.append(
                _finding(
                    "sudo-usage",
                    recipe.line,
                    "recipe runs sudo; it will prompt or fail in CI and hides what needs root",
                    command,
                )
            )

        if DOCKER_RUN.search(command) and PRIVILEGED.search(command):
            findings.append(
                _finding(
                    "docker-privileged",
                    recipe.line,
                    "docker run --privileged gives the container the host's capabilities",
                    command,
                )
            )

        if RECURSIVE_MAKE.search(command) and not command.lstrip().startswith("#"):
            findings.append(
                _finding(
                    "recursive-make",
                    recipe.line,
                    "calls make instead of $(MAKE); job server and flags are not inherited",
                    command,
                )
            )

        if IGNORE_ERRORS.match(command):
            findings.append(
                _finding(
                    "ignore-errors",
                    recipe.line,
                    "leading - hides a failing command",
                    command,
                )
            )

        for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S+)", command):
            if _secret_literal(match.group(1), match.group(2)):
                findings.append(
                    _finding(
                        "secret-literal",
                        recipe.line,
                        f"{match.group(1)} is set to a literal secret in the recipe",
                        f"{match.group(1)}=...",
                    )
                )
                break

    for rule in parsed.rules:
        for target in rule.targets:
            if target in PHONY_CANDIDATES and target not in parsed.phony and not rule.prerequisites:
                findings.append(
                    _finding(
                        "missing-phony",
                        rule.line,
                        f"target {target!r} has no prerequisites and is not listed in .PHONY",
                        f"{target}:",
                    )
                )

    return findings


def analyse_text(text: str) -> List[Finding]:
    return analyse(parse(text))


def sort_findings(findings: List[Finding]) -> List[Finding]:
    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(findings, key=lambda f: (rank.get(f.severity, 3), f.line, f.rule))
