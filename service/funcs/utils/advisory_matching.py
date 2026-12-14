import re
from packageurl import PackageURL
from service.funcs.utils.purl_matching import UnsupportedPackage, package_coordinates, same_package, VERSION_TYPES


ECOSYSTEMS = {
    "PyPI": ("pypi", "python"), "pip": ("pypi", "python"),
    "npm": ("npm", "semver"), "Maven": ("maven", "maven"), "maven": ("maven", "maven"),
    "NuGet": ("nuget", "nuget"), "nuget": ("nuget", "nuget"),
    "RubyGems": ("gem", "rubygems"), "rubygems": ("gem", "rubygems"),
    "Go": ("golang", "golang"), "go": ("golang", "golang"),
    "Packagist": ("composer", "composer"), "composer": ("composer", "composer"),
    "crates.io": ("cargo", "semver"), "rust": ("cargo", "semver"),
}
REGISTRY_BY_TYPE = {
    "pypi": "https://pypi.org", "npm": "https://registry.npmjs.org",
    "maven": "https://repo.maven.apache.org", "nuget": "https://api.nuget.org",
    "gem": "https://rubygems.org", "golang": "https://pkg.go.dev",
    "composer": "https://packagist.org", "cargo": "https://crates.io",
}
SCHEME_BY_TYPE = {kind: scheme for kind, scheme in ECOSYSTEMS.values()}


def advisory_coordinates(package: dict) -> PackageURL:
    if not isinstance(package, dict):
        raise UnsupportedPackage("Advisory package is not an object")
    ecosystem, name = package.get("ecosystem"), package.get("name")
    info = ECOSYSTEMS.get(ecosystem) if isinstance(ecosystem, str) else None
    if package.get("purl"):
        base = package_coordinates({"packageURL": package["purl"]})
        if info and base.type != info[0]:
            raise UnsupportedPackage("PURL conflicts with the declared ecosystem")
        if info and isinstance(name, str):
            named = package_coordinates({"collectionURL": REGISTRY_BY_TYPE[info[0]], "packageName": name})
            if not same_package(named, base):
                raise UnsupportedPackage("PURL conflicts with the declared package name")
        return base
    if not info or not isinstance(name, str):
        raise UnsupportedPackage("Unsupported advisory ecosystem or missing package name")
    return package_coordinates({"collectionURL": REGISTRY_BY_TYPE[info[0]], "packageName": name})


def github_affected(rule: str, version: str, purl_type: str) -> str:
    comparator = VERSION_TYPES.get(SCHEME_BY_TYPE.get(purl_type))
    if not comparator or not isinstance(rule, str) or not rule.strip():
        return "unknown"
    try:
        current = comparator(version)
        alternatives = []
        for alternative in rule.split("||"):
            included = True
            for clause in alternative.split(","):
                match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*([^\s<>=~^*,|]+)\s*", clause)
                if not match:
                    return "unknown"
                op, bound = match.groups()
                bound = comparator(bound)
                included = included and {"<": current < bound, "<=": current <= bound,
                    ">": current > bound, ">=": current >= bound, "=": current == bound}[op or "="]
            alternatives.append(included)
        return "affected" if any(alternatives) else "unaffected"
    except (ValueError, TypeError):
        return "unknown"


def osv_affected(affected: dict, version: str, purl_type: str) -> str:
    versions, ranges = affected.get("versions", []), affected.get("ranges", [])
    if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions) or not isinstance(ranges, list):
        return "unknown"
    if version in versions:
        return "affected"
    unknown = False
    for item in ranges:
        if not isinstance(item, dict):
            unknown = True
            continue
        scheme = "semver" if item.get("type") == "SEMVER" else SCHEME_BY_TYPE.get(purl_type) if item.get("type") == "ECOSYSTEM" else None
        comparator = VERSION_TYPES.get(scheme)
        events = item.get("events")
        if not comparator or not isinstance(events, list) or not events:
            unknown = True
            continue
        try:
            current = comparator(version)
            changes, limits = [], []
            introduced = False
            for event in events:
                if not isinstance(event, dict) or len(event) != 1:
                    raise ValueError("Invalid OSV event")
                kind, value = next(iter(event.items()))
                if kind not in {"introduced", "fixed", "last_affected", "limit"} or not isinstance(value, str):
                    raise ValueError("Invalid OSV event")
                if kind == "introduced":
                    introduced = True
                if kind == "limit":
                    limits.append(None if value == "*" else comparator(value))
                else:
                    changes.append((None if kind == "introduced" and value == "0" else comparator(value), kind))
            if not introduced:
                raise ValueError("OSV range has no introduction")
            if limits and not any(limit is None or current < limit for limit in limits):
                continue
            state = False
            for bound, kind in sorted(changes, key=lambda event: (event[0] is not None, event[0], event[1])):
                if kind == "introduced" and (bound is None or current >= bound):
                    state = True
                elif kind == "fixed" and current >= bound:
                    state = False
                elif kind == "last_affected" and current > bound:
                    state = False
            if state:
                return "affected"
        except (ValueError, TypeError):
            unknown = True
    if unknown or not (versions or ranges):
        return "unknown"
    return "unaffected"
