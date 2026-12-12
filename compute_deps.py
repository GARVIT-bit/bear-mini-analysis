"""
Print the dependency closure of one installed package as JSON (run with the virtual
environment's Python). Used to separate real dependencies from environment tools such as pip.

Usage: python compute_deps.py requests > sboms/requests-deps.json
"""
import json
import re
import sys
from importlib import metadata


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements(dist_name):
    try:
        reqs = metadata.requires(dist_name) or []
    except metadata.PackageNotFoundError:
        return []
    out = []
    for r in reqs:
        req, _, marker = r.partition(";")
        if "extra" in marker:  # optional extras are not installed by default
            continue
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if m:
            out.append(m.group(1))
    return out


def closure(root):
    seen, stack = set(), [root]
    while stack:
        name = norm(stack.pop())
        if name in seen:
            continue
        try:
            metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue  # e.g. a marker excluded it on this platform
        seen.add(name)
        stack.extend(requirements(name))
    return sorted(seen)


if __name__ == "__main__":
    print(json.dumps(closure(sys.argv[1])))
