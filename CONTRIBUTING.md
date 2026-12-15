# Contributing

Thanks for improving the manual. Keep changes practical, tested, and easy to read directly on GitHub.

## Ground rules

- **Markdown only.** No site generator, HTML pages, or build step for reading. Guides live in `docs/`, linked from [docs/README.md](docs/README.md) and the main [README](README.md).
- **Test commands and scripts.** If you add or change a script, add/update an end-to-end test in `tests/test_scripts.py` and run `python3 -m unittest discover -s tests -v`.
- **Keep scripts standalone.** Python scripts should run from the repo root with `python3 scripts/<path>.py`, prefer the standard library, and degrade gracefully when an optional dependency is missing.
- **Verify links.** Write-up and resource links should be checked with redirects (desktop User-Agent for CTFtime). Add a one-line takeaway for every write-up.
- **Version caveats.** CTF tooling changes quickly. If a flag/version is from upstream docs at a point in time, say so or link the source.
- **Scope.** Bypass/instrumentation content must stay framed for CTF, owned apps, and authorized lab targets.

## Adding a script

1. Put it in the matching folder under `scripts/`.
2. Include a module docstring with 3–6 copy-pasteable examples.
3. Support `--help`; add `--json` if output can feed another tool.
4. Avoid destructive defaults (dry-run + backups for patches, extraction path checks).
5. Add an end-to-end test in `tests/test_scripts.py` using generated fixtures, not the network.
6. Link it from `scripts/README.md`, `docs/README.md`, the main `README.md` script table, and the relevant chapter.

## Adding a write-up link

Add a row to the matching category table in [docs/writeups.md](docs/writeups.md), replacing the title/URL example with a real write-up:

```markdown
| [Title (Author / Site)](WRITEUP_URL) | Year | The specific trick worth stealing in one sentence. |
```

(Replace `WRITEUP_URL` with the actual write-up URL.)

Prefer direct write-up URLs (not search pages), real titles/authors, and techniques that match the target category. Check the URL with `curl -sSL -o /dev/null -w '%{http_code}' <url>` (use a browser User-Agent for CTFtime).

## Fixing an error

Open an issue or PR with the file/command/line, the tool version, what you expected, and what happened. Corrections with a reproducible command or official source are merged fastest.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
