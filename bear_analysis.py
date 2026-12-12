"""
Mini BEAR pipeline: does a well-scored project inherit risk from its dependencies?

Steps (the BEAR idea on a small scale):
  1. Read a Syft SBOM (syft-json) of a Python environment, or a `pip list --format=json` file.
  2. Keep only the project's real dependencies (from compute_deps.py); flag anything else,
     such as pip or setuptools, as an "environment" package and leave it out of the summary.
  3. For each package, ask deps.dev for its source repository.
  4. Get the repo's OpenSSF Scorecard result: first from the public Scorecard API, and if it has
     no entry, from the Scorecard snapshot that deps.dev keeps (recorded with its date).
  5. Check OSV for known vulnerabilities in that exact version.
  6. Print a table and a summary, and save everything to CSV.

Usage:
  python bear_analysis.py sboms/requests.json --deps sboms/requests-deps.json --project github.com/psf/requests

Standard library only.
"""

import argparse
import csv
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SCORECARD_API = "https://api.securityscorecards.dev/projects/{repo}"
DEPSDEV_VERSION = "https://api.deps.dev/v3/systems/pypi/packages/{name}/versions/{version}"
DEPSDEV_PROJECT = "https://api.deps.dev/v3/projects/{project}"
OSV_QUERY = "https://api.osv.dev/v1/query"


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def http_json(url, data=None):
    """GET (or POST if data is given) and return parsed JSON, or None on 404/errors."""
    body = None
    headers = {"User-Agent": "bear-mini-analysis"}
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code == 429:
                time.sleep(2 * (attempt + 1))
                continue
            print(f"  ! HTTP {e.code} for {url}", file=sys.stderr)
            return None
        except (urllib.error.URLError, TimeoutError) as e:
            print(f"  ! network error for {url}: {e}", file=sys.stderr)
            time.sleep(1)
    return None


def read_packages(path):
    """Return sorted (name, version) pairs from a syft-json SBOM or a pip-list JSON file."""
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    pkgs = set()
    if isinstance(data, list):  # `pip list --format=json`
        for p in data:
            if p.get("name") and p.get("version"):
                pkgs.add((norm(p["name"]), p["version"]))
        return sorted(pkgs)
    for art in data.get("artifacts", []):
        purl = art.get("purl", "") or ""
        if art.get("type") == "python" or purl.startswith("pkg:pypi/"):
            name, version = art.get("name"), art.get("version")
            if name and version and version not in ("UNKNOWN", ""):
                pkgs.add((norm(name), version))
    return sorted(pkgs)


def source_repo(name, version):
    """Ask deps.dev for the package version's source repository (e.g. github.com/psf/requests)."""
    url = DEPSDEV_VERSION.format(name=urllib.parse.quote(name, safe=""),
                                 version=urllib.parse.quote(version, safe=""))
    data = http_json(url)
    if not data:
        return None
    for rel in data.get("relatedProjects", []):
        if rel.get("relationType") == "SOURCE_REPO":
            return rel.get("projectKey", {}).get("id")
    return None


def scorecard(repo):
    """Return (score, {check: score}, source, date). Tries the Scorecard API, then deps.dev."""
    if not repo or not repo.startswith("github.com/"):
        return None, {}, "", ""
    data = http_json(SCORECARD_API.format(repo=repo))
    if data and data.get("score") is not None:
        checks = {c.get("name"): c.get("score") for c in data.get("checks", [])}
        return data.get("score"), checks, "scorecard-api", data.get("date", "")
    proj = http_json(DEPSDEV_PROJECT.format(project=urllib.parse.quote(repo, safe="")))
    sc = (proj or {}).get("scorecard")
    if sc and sc.get("overallScore") is not None:
        checks = {c.get("name"): c.get("score") for c in sc.get("checks", [])}
        return sc.get("overallScore"), checks, "deps.dev", (sc.get("date") or "")[:10]
    return None, {}, "none", ""


def osv_vulns(name, version):
    data = http_json(OSV_QUERY, {"package": {"name": name, "ecosystem": "PyPI"}, "version": version})
    return [v.get("id") for v in (data or {}).get("vulns", [])]


def main():
    ap = argparse.ArgumentParser(description="Mini BEAR analysis on an SBOM")
    ap.add_argument("sbom", help="syft-json SBOM or pip-list JSON file")
    ap.add_argument("--deps", help="JSON list of the project's real dependencies (from compute_deps.py)")
    ap.add_argument("--project", help="the project's own repo, e.g. github.com/psf/requests")
    ap.add_argument("--low", type=float, default=5.0, help="scores below this count as 'low' (default 5.0)")
    ap.add_argument("--out", default="results.csv", help="CSV output file")
    args = ap.parse_args()

    project_score = None
    if args.project:
        project_score, _, src, date = scorecard(args.project)
        shown = f"{project_score} ({src}, {date})" if project_score is not None else "not found"
        print(f"\nProject {args.project}: Scorecard {shown}\n")

    keep = None
    if args.deps:
        with open(args.deps, encoding="utf-8-sig") as f:
            keep = {norm(n) for n in json.load(f)}

    pkgs = read_packages(args.sbom)
    if not pkgs:
        print("No Python packages found in the SBOM.")
        return
    print(f"Found {len(pkgs)} Python packages in the SBOM. Looking each one up...\n")

    rows = []
    for name, version in pkgs:
        role = "dependency" if keep is None or name in keep else "environment"
        repo = source_repo(name, version)
        score, checks, src, date = scorecard(repo)
        vulns = osv_vulns(name, version)
        weakest = sorted((v, k) for k, v in checks.items() if isinstance(v, (int, float)) and v >= 0)[:3]
        rows.append({
            "package": name, "version": version, "role": role,
            "source_repo": repo or "unknown",
            "scorecard": score if score is not None else "no data",
            "scorecard_source": src, "scorecard_date": date,
            "weakest_checks": "; ".join(f"{k}={v}" for v, k in weakest),
            "known_vulns": len(vulns), "vuln_ids": " ".join(vulns),
        })
        time.sleep(0.2)

    print(f"{'package':24} {'version':11} {'role':11} {'score':>6} {'source':13} {'vulns':>5}  weakest checks")
    for r in rows:
        print(f"{r['package'][:24]:24} {r['version'][:11]:11} {r['role']:11} {str(r['scorecard']):>6} "
              f"{r['scorecard_source']:13} {r['known_vulns']:>5}  {r['weakest_checks']}")

    deps = [r for r in rows if r["role"] == "dependency"]
    env = [r for r in rows if r["role"] == "environment"]
    scored = [r for r in deps if isinstance(r["scorecard"], (int, float))]
    low = [r for r in scored if r["scorecard"] < args.low]
    below_project = [r for r in scored if project_score is not None and r["scorecard"] < project_score]
    vulnerable = [r for r in deps if r["known_vulns"] > 0]
    no_data = [r for r in deps if not isinstance(r["scorecard"], (int, float))]
    from_depsdev = [r for r in scored if r["scorecard_source"] == "deps.dev"]

    print("\nSummary (real dependencies only)")
    print(f"  packages that are real dependencies:    {len(deps)}")
    print(f"  environment packages left out:          {len(env)}  {[r['package'] for r in env]}")
    print(f"  scored below the project's own score:   {len(below_project)}  {[r['package'] for r in below_project]}")
    print(f"  scored below {args.low}:                      {len(low)}  {[r['package'] for r in low]}")
    print(f"  with known vulnerabilities:             {len(vulnerable)}  {[r['package'] for r in vulnerable]}")
    print(f"  score only from deps.dev snapshot:      {len(from_depsdev)}  {[r['package'] for r in from_depsdev]}")
    print(f"  no Scorecard data anywhere:             {len(no_data)}  {[r['package'] for r in no_data]}")

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"\nSaved full results to {args.out}")


if __name__ == "__main__":
    main()
