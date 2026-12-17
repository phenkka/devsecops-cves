import pytest
from service.funcs.utils.product_metadata import product_metadata


def record(external=None, regions=None, extra=()):
    rows = list(extra)
    if external is not None:
        rows.append({"name": "EXTERNAL", "value": external})
    if regions is not None:
        rows.append({"name": "DEPLOYED_REGIONS", "value": regions})
    return {"product_meta": rows}


@pytest.mark.parametrize("value,expected", [("TRUE", True), ("FALSE", False), (" true ", True),
                                            ("false", False), (None, None)])
def test_explicit_external_values_and_absence_are_distinguished(value, expected):
    result = product_metadata(record(value))
    assert result["external"] is expected and result["external_valid"] and result["issues"] == []


def test_external_true_is_not_cancelled_by_internal_true():
    result = product_metadata(record("TRUE", extra=[{"name": "INTERNAL", "value": "TRUE"}]))
    assert result["external"] is True and result["issues"] == []


def test_regions_are_normalized_and_deduplicated():
    result = product_metadata(record(regions=" ru, BY,kz,AE, SA,QA,ru "))
    assert result["deployed_regions"] == ["RU", "BY", "KZ", "AE", "SA", "QA"]
    assert result["external"] is None and result["issues"] == []


@pytest.mark.parametrize("value", ["YES", "1", "unknown", "", True, 1])
def test_invalid_external_does_not_silently_become_false(value):
    result = product_metadata(record(value))
    assert result["external"] is None and not result["external_valid"] and result["issues"]


def test_conflicting_external_values_are_unknown_and_reported():
    result = product_metadata(record("TRUE", extra=[{"name": "EXTERNAL", "value": "FALSE"}]))
    assert result["external"] is None and not result["external_valid"] and result["issues"]
    assert product_metadata(record("TRUE", extra=[{"name": "external", "value": " true "}]))["external"] is True


def test_invalid_region_does_not_hide_valid_external_metadata():
    result = product_metadata(record("TRUE", "RU,https://example.test"))
    assert result["external"] is True and result["external_valid"]
    assert result["deployed_regions"] == ["RU"] and not result["regions_valid"] and result["issues"]


@pytest.mark.parametrize("product", [{}, {"product_meta": None}, {"product_meta": []}])
def test_absent_optional_metadata_has_no_parsing_error(product):
    result = product_metadata(product)
    assert result["external"] is None and result["deployed_regions"] == []
    assert result["external_valid"] and result["regions_valid"] and result["issues"] == []


@pytest.mark.parametrize("value", [None, "", "  ", "-", "не указано"])
def test_unspecified_region_metadata_has_no_parsing_error(value):
    result = product_metadata(record(extra=[{"name": "DEPLOYED_REGIONS", "value": value}]))
    assert result["deployed_regions"] == []
    assert result["regions_valid"] and result["issues"] == []


@pytest.mark.parametrize("product", [{"product_meta": {}},
                                      {"product_meta": [None]}, {"product_meta": [{"value": "TRUE"}]}])
def test_invalid_metadata_is_not_a_confirmed_negative(product):
    result = product_metadata(product)
    assert result["external"] is None and not result["external_valid"] and result["issues"]


def test_unrelated_fields_do_not_affect_priority_parsing():
    result = product_metadata(record("TRUE", extra=[{"name": "CLOC", "value": 62910}]))
    assert result["external"] is True and result["issues"] == []
