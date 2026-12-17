import pytest
from packageurl import PackageURL
from service.funcs.utils.purl_matching import (
    UnsupportedPackage, affected_status, package_coordinates, same_package, versioned_purl,
)


@pytest.mark.parametrize("registry,name,expected", [
    ("https://pypi.org", "Requests", "pkg:pypi/requests"),
    ("https://registry.npmjs.org", "@example/parser", "pkg:npm/%40example/parser"),
    ("https://repo.maven.apache.org/maven2", "org.example:parser", "pkg:maven/org.example/parser"),
    ("https://www.nuget.org/packages", "Example.Parser", "pkg:nuget/Example.Parser"),
    ("https://packagist.org", "example/parser", "pkg:composer/example/parser"),
    ("https://crates.io", "parser", "pkg:cargo/parser"),
])
def test_uses_registry_and_package_coordinates(registry, name, expected):
    assert package_coordinates({"collectionURL": registry, "packageName": name}).to_string() == expected


@pytest.mark.parametrize("product", [
    {"vendor": "Example", "product": "Parser", "description": "Use requests before 3.0"},
    {"collectionURL": "https://unknown.example.org", "packageName": "parser"},
    {"collectionURL": "https://repo.maven.apache.org", "packageName": "parser"},
    {"packageURL": "pkg:pypi/requests@2.31.0"},
])
def test_does_not_guess_missing_or_ambiguous_coordinates(product):
    with pytest.raises(UnsupportedPackage):
        package_coordinates(product)


@pytest.mark.parametrize("scheme,lower,upper,version,expected", [
    ("semver", "1.0.0", "1.15.3", "1.9.0", "affected"),
    ("semver", "1.0.0", "1.15.3", "1.15.3", "unaffected"),
    ("semver", "1.0.0", "1.15.3", "0.9.0", "unaffected"),
    ("semver", "0", "2.0.0", "2.0.0-beta.1", "affected"),
    ("python", "0", "2.32.0", "2.31.0", "affected"),
    ("nuget", "1.0.0", "1.15.3", "1.9.0", "affected"),
    ("maven", "1.0", "2.0", "1.9", "affected"),
    ("custom", "1", "2", "1.5", "unknown"),
    ("semver", "0", "1.*", "1.1.0", "unknown"),
])
def test_version_comparison_uses_declared_scheme(scheme, lower, upper, version, expected):
    product = {"defaultStatus": "unaffected", "versions": [{
        "version": lower, "lessThan": upper, "versionType": scheme, "status": "affected",
    }]}
    assert affected_status(product, version) == expected


def test_inclusive_upper_and_sorted_status_changes():
    product = {"defaultStatus": "unaffected", "versions": [{
        "version": "0", "lessThanOrEqual": "3.0.0", "versionType": "semver", "status": "affected",
        "changes": [{"at": "2.0.0", "status": "affected"}, {"at": "1.0.0", "status": "unaffected"}],
    }]}
    assert affected_status(product, "1.5.0") == "unaffected"
    assert affected_status(product, "3.0.0") == "affected"
    assert affected_status(product, "3.0.1") == "unaffected"


def test_single_versions_and_default_unknown():
    product = {"versions": [{"version": "1.2.3", "status": "affected"}]}
    assert affected_status(product, "1.2.3") == "affected"
    assert affected_status(product, "1.2.4") == "unknown"


def test_purl_matching_keeps_ecosystems_namespaces_and_qualifiers():
    base = PackageURL.from_string("pkg:maven/org.example/parser")
    installed = PackageURL.from_string("pkg:maven/org.example/parser@1.2.3?classifier=sources")
    assert same_package(base, installed)
    assert not same_package(base, PackageURL.from_string("pkg:maven/other.example/parser@1.2.3"))
    assert not same_package(base, PackageURL.from_string("pkg:npm/parser@1.2.3"))
    assert versioned_purl(base, installed, "1.2.3") == "pkg:maven/org.example/parser@1.2.3?classifier=sources"
    assert versioned_purl(base, installed, "2.0.0") == "pkg:maven/org.example/parser@2.0.0?classifier=sources"


def test_nuget_is_case_insensitive_and_pypi_normalizes_separators():
    nuget = package_coordinates({"packageURL": "pkg:nuget/Example.Parser"})
    installed = PackageURL.from_string("pkg:nuget/example.parser@1.2.3")
    assert same_package(nuget, installed)
    assert versioned_purl(nuget, installed, "1.2.3") == "pkg:nuget/example.parser@1.2.3"
    pypi = package_coordinates({"packageURL": "pkg:pypi/Example.Parser"})
    assert pypi.name == "example-parser"
    assert same_package(pypi, PackageURL.from_string("pkg:pypi/example_parser@1.2.3"))


def test_malformed_version_status_is_unknown_instead_of_crashing_worker():
    product = {"versions": [{"version": "1.2.3", "status": ["affected"]}]}
    assert affected_status(product, "1.2.3") == "unknown"
