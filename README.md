# bear-mini-analysis

A small prototype of the question behind the OpenSSF **BEAR** mentorship:
*do projects with good OpenSSF Scorecard scores still inherit risk from weak or vulnerable dependencies?*

For one PyPI package, the pipeline:

1. Installs it in a clean virtual environment.
2. Generates an SBOM with **Syft** (run in Docker; falls back to `pip list` if Syft can't run).
3. Separates the package's **real dependencies** from environment tools (pip, setuptools) using the
   installed packages' metadata, so tooling doesn't distort the results.
4. Maps each dependency to its source repository with **deps.dev**.
5. Gets each repository's **OpenSSF Scorecard** result from the public Scorecard API, falling back to the
   Scorecard snapshot deps.dev keeps when the API has no entry (the source and date are recorded).
6. Checks **OSV** for known vulnerabilities in the exact installed version.

## Results so far

See [`results/`](results/) for `requests`, `flask` and `pandas`. Each CSV lists every package with its
role (dependency or environment), Scorecard score, where the score came from, the weakest checks and
known vulnerabilities.

Observations:

- **Coverage gaps between data sources.** The public Scorecard API had no entry for jinja2, click or certifi,
  while deps.dev held older Scorecard snapshots for them; blinker had no data in either. "No data" can't be
  read as "low risk", and the source and date of each score matter.
- **Environment noise in SBOMs.** Scanning an environment picks up pip itself (with known vulnerabilities in
  the bundled version), even though it isn't a dependency of any of these projects. It has to be filtered out.
- **Common weak checks.** CII-Best-Practices was low almost everywhere, and Code-Review scored 0 across the
  Pallets projects.

## Run it (Windows, PowerShell)

Requires Python 3 and, for real Syft, Docker Desktop.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\run_bear.ps1 -Package flask -Project github.com/pallets/flask
```

Scorecard API scores are computed periodically and only for repositories in its scan list; deps.dev
snapshots can be older. Results reflect the date they were collected.
