from urllib.parse import urlsplit
from packageurl import PackageURL
from packaging.utils import canonicalize_name
from univers import versions


class UnsupportedPackage(ValueError):
    pass


REGISTRIES = {
    "pypi.org": "pypi", "pypi.python.org": "pypi",
    "registry.npmjs.org": "npm", "www.npmjs.com": "npm", "npmjs.com": "npm",
    "nuget.org": "nuget", "www.nuget.org": "nuget", "api.nuget.org": "nuget",
    "repo.maven.apache.org": "maven", "repo1.maven.org": "maven",
    "search.maven.org": "maven", "central.sonatype.com": "maven",
    "rubygems.org": "gem", "crates.io": "cargo", "packagist.org": "composer",
    "pkg.go.dev": "golang", "proxy.golang.org": "golang", "golang.org": "golang",
}

VERSION_TYPES = {
    "semver": versions.SemverVersion,
    "python": versions.PypiVersion, "pypi": versions.PypiVersion,
    "maven": versions.MavenVersion, "nuget": versions.NugetVersion,
    "rpm": versions.RpmVersion, "debian": versions.DebianVersion,
    "rubygems": versions.RubygemsVersion,
    "golang": versions.GolangVersion, "composer": versions.ComposerVersion,
}


def package_coordinates(product: dict) -> PackageURL:
    if not isinstance(product, dict):
        raise UnsupportedPackage("Affected product must be an object")
    try:
        if product.get("packageURL"):
            if not isinstance(product["packageURL"], str):
                raise UnsupportedPackage("CNA packageURL must be a string")
            purl = PackageURL.from_string(product["packageURL"])
            if purl.version:
                raise UnsupportedPackage("CNA packageURL must not contain a version")
            if purl.type == "pypi":
                purl = purl._replace(name=canonicalize_name(purl.name))
            return purl
        registry_url = product.get("collectionURL", "")
        if not isinstance(registry_url, str):
            raise UnsupportedPackage("CNA collectionURL must be a string")
        registry = urlsplit(registry_url)
        kind = REGISTRIES.get(registry.hostname)
        name = product.get("packageName")
        if not kind or not isinstance(name, str) or not name.strip():
            raise UnsupportedPackage("No exact package coordinates in the CNA record")
        namespace = None
        if kind == "maven":
            parts = name.split(":")
            if len(parts) != 2 or not all(parts):
                raise UnsupportedPackage("Maven coordinates must contain group and artifact")
            namespace, name = parts
        elif kind in {"composer", "golang"} or (kind == "npm" and name.startswith("@")):
            namespace, separator, name = name.rpartition("/")
            if not separator or not namespace or not name:
                raise UnsupportedPackage("Package namespace is missing")
        elif "/" in name:
            raise UnsupportedPackage("Unexpected package namespace")
        if kind == "pypi":
            name = canonicalize_name(name)
        return PackageURL(type=kind, namespace=namespace, name=name)
    except (TypeError, ValueError) as exc:
        raise UnsupportedPackage(str(exc)) from exc


def same_package(base: PackageURL, candidate: PackageURL) -> bool:
    def name_key(purl):
        if purl.type == "nuget":
            return purl.name.casefold()
        if purl.type == "pypi":
            return canonicalize_name(purl.name)
        return purl.name
    return (
        (base.type, base.namespace, name_key(base)) == (candidate.type, candidate.namespace, name_key(candidate))
        and all(candidate.qualifiers.get(k) == v for k, v in base.qualifiers.items())
        and (not base.subpath or base.subpath == candidate.subpath)
    )


def affected_status(product: dict, version: str) -> str:
    entries = product.get("versions", [])
    if not isinstance(entries, list):
        return "unknown"
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("status"), str)
            or entry["status"] not in {"affected", "unaffected", "unknown"}
        ):
            return "unknown"
        lower = entry.get("version")
        if not isinstance(lower, str):
            return "unknown"
        exclusive, inclusive = entry.get("lessThan"), entry.get("lessThanOrEqual")
        if exclusive is None and inclusive is None:
            if lower == version:
                return entry["status"]
            continue
        scheme = entry.get("versionType")
        comparator = VERSION_TYPES.get(scheme) if isinstance(scheme, str) else None
        upper = exclusive if exclusive is not None else inclusive
        if not comparator or not isinstance(upper, str) or ("*" in upper and upper != "*"):
            return "unknown"
        try:
            current = comparator(version)
            if lower not in {"0", "*"} and current < comparator(lower):
                continue
            if upper != "*":
                bound = comparator(upper)
                outside = current >= bound if exclusive is not None else current > bound
                if outside:
                    continue
            state = entry["status"]
            changes = sorted(entry.get("changes", []), key=lambda change: comparator(change["at"]))
            for change in changes:
                if change.get("status") not in {"affected", "unaffected", "unknown"}:
                    return "unknown"
                if comparator(change["at"]) <= current:
                    state = change["status"]
            return state
        except (ValueError, TypeError, KeyError):
            return "unknown"
    default = product.get("defaultStatus", "unknown")
    return default if isinstance(default, str) and default in {"affected", "unaffected", "unknown"} else "unknown"


def versioned_purl(base: PackageURL, installed: PackageURL, version: str) -> str:
    if not same_package(base, installed):
        raise ValueError("Installed package does not match the CNA coordinates")
    return PackageURL(
        type=installed.type, namespace=installed.namespace, name=installed.name, version=version,
        qualifiers=installed.qualifiers, subpath=installed.subpath,
    ).to_string()
