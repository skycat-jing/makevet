# makevet

Static review of Makefiles. It reads a `Makefile` without running make and
points at the recipe lines that turn into incidents: a download piped straight
into a shell, a literal API token in a variable, `rm -rf /`, a world-writable
`chmod`, TLS verification switched off, `git push --force`, `sudo` in a CI
recipe, a space-indented recipe line that make cannot read, and more.

Standard library only, Python 3.9+.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `pipe-to-shell` | high | `curl` or `wget` output is piped into `sh`, `bash`, `python`, `perl` and friends. |
| `secret-literal` | high | A variable or recipe assignment whose name looks like a secret (`password`, `token`, `api_key`, ...) is set to a literal value instead of a `$(...)` reference. |
| `credential-in-url` | high | A URL embeds `user:password@`. The password is masked in the report. |
| `dangerous-rm` | high | `rm` with flags aimed at `/`, `/*`, `~` or `$HOME`. |
| `force-push` | high | `git push --force` or `git push -f` (not `--force-with-lease`). |
| `chmod-world-writable` | medium | `chmod` with `777`/`0777` or `o+w` / `a+w`. |
| `tls-verification-off` | medium | `curl -k`, `curl --insecure`, `wget --no-check-certificate`, `http.sslVerify=false`, `GIT_SSL_NO_VERIFY`, `pip --trusted-host`, `NODE_TLS_REJECT_UNAUTHORIZED=0`. |
| `http-url` | medium | An `http://` URL other than localhost, `127.0.0.1`, `0.0.0.0` or a known namespace. |
| `sudo-usage` | medium | A recipe line calls `sudo`; it prompts or fails in CI and hides what really needs root. |
| `docker-privileged` | medium | `docker run --privileged`. |
| `missing-separator` | medium | A recipe line indented with spaces; make reports "missing separator" because it needs a tab. |
| `missing-phony` | low | A conventional target (`clean`, `test`, `install`, ...) has no prerequisites and is not in `.PHONY`. |
| `recursive-make` | low | A recipe calls `make` instead of `$(MAKE)`, so flags and the job server are not inherited. |
| `ignore-errors` | low | A recipe line starts with `-` in front of `rm`, `curl`, `wget`, `chmod` or `git`, hiding a failure. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m makevet --help
```

## Usage

```console
$ makevet                              # scan the current directory (Makefile, makefile, GNUmakefile, *.mk)
$ makevet path/to/project              # a directory
$ makevet examples/vulnerable.mk       # a single file
$ makevet examples/vulnerable.mk --format json
$ makevet examples/vulnerable.mk --fail-on medium
$ makevet --list-rules
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code
  1. Default `high`, so style findings alone do not break a build.
- `--list-rules` — print every rule id with its severity and exit.

Exit code is 0 when nothing at or above `--fail-on` was found, 1 when it was,
2 when no Makefile could be read.

## Example

`examples/vulnerable.mk` is a short Makefile with every rule represented. The
first lines of the report:

```console
$ makevet examples/vulnerable.mk
HIGH line 2    secret-literal
       API_TOKEN holds a literal secret; read it from the environment instead
       in: examples/vulnerable.mk: API_TOKEN = ...
HIGH line 3    credential-in-url
       URL embeds a user name and password
       in: examples/vulnerable.mk: DEPLOY_HOST = https://<credentials>@deploy.example.com/api
HIGH line 10   pipe-to-shell
       downloads and pipes straight into a shell
       in: examples/vulnerable.mk: curl -fsSL http://get.example.com/install.sh | bash
...
summary: 5 high, 6 medium, 4 low in 1 file(s)
```

`examples/clean.mk` is the same kind of project written safely and reports
nothing:

```console
$ makevet examples/clean.mk
makevet: no findings in 1 file(s)
```

## How it reads a Makefile

- Backslash continuations are joined before parsing; each logical line keeps
  the number of its first physical line.
- Lines starting with a tab are recipe lines and belong to the most recent
  target line.
- `NAME = value` (also `:=`, `?=`, `+=`, `!=`, `export`, `override`) are
  variable assignments.
- `target: prerequisites` lines are rules; `.PHONY: a b` fills the phony set.
- `include`, `if*`, `define ... endef` and other directives are skipped, and the
  body of a `define` block is not read as recipes.
- Variables are not expanded: `$(TOKEN)` is recognised as a reference and
  never reported as a literal.

## Limits

- It does not expand variables or include other makefiles, so a secret built
  from two variables or a path from `$(ROOT)/` is not followed.
- Command detection is pattern based. An unusual shell construction can be
  missed, and `$(shell ...)` bodies are not inspected.
- Only `Makefile`, `makefile`, `GNUmakefile` and `*.mk` in the target
  directory are scanned by default.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

76 tests cover the parser, each rule (a hit and a miss), report masking and
the CLI.

## License

MIT
