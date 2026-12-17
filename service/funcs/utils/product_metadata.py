import re


def product_metadata(product: dict) -> dict:
    fields = {"EXTERNAL": [], "DEPLOYED_REGIONS": []}
    valid = dict.fromkeys(fields, True)
    issues = []
    rows = product.get("product_meta")
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        rows = []
        valid = dict.fromkeys(fields, False)
        issues.append("Product product_meta is not an array")
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            valid = dict.fromkeys(fields, False)
            issues.append("Invalid Product metadata item")
            continue
        name = row["name"].strip().upper()
        if name not in fields:
            continue
        value = row.get("value")
        if name == "DEPLOYED_REGIONS" and value is None:
            continue
        if not isinstance(value, str):
            valid[name] = False
            issues.append(f"{name} must be a string")
            continue
        fields[name].append(value.strip().upper())
    external_values = set(fields["EXTERNAL"])
    if external_values - {"TRUE", "FALSE"} or len(external_values) > 1:
        valid["EXTERNAL"] = False
        issues.append("EXTERNAL is invalid or has conflicting values")
    external = next(iter(external_values)) == "TRUE" if external_values and valid["EXTERNAL"] else None
    regions = []
    invalid_region = False
    for value in fields["DEPLOYED_REGIONS"]:
        for region in value.split(","):
            region = region.strip()
            if not region:
                continue
            if not re.fullmatch(r"[A-Z]{2}", region):
                invalid_region = True
                continue
            if region not in regions:
                regions.append(region)
    if regions and invalid_region:
        valid["DEPLOYED_REGIONS"] = False
        issues.append("DEPLOYED_REGIONS must contain comma-separated two-letter region codes")
    return {"external": external, "deployed_regions": regions,
            "external_valid": valid["EXTERNAL"], "regions_valid": valid["DEPLOYED_REGIONS"],
            "issues": list(dict.fromkeys(issues))}
