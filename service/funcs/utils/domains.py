import ipaddress
import idna


DEFAULT_PRIORITY_DOMAINS = "goldapple.ru,goldapple.by,goldapple.kz,goldapple.ae,goldapple.sa,goldapple.qa"


def normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Domain must be a non-empty hostname")
    value = value.removesuffix(".")
    try:
        domain = idna.encode(value, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise ValueError("Invalid domain hostname") from exc
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("Expected a domain, not an IP address")


def priority_domains(value: str) -> tuple[str, ...]:
    if not value.strip():
        return ()
    domains = tuple(dict.fromkeys(normalize_domain(item.strip()) for item in value.split(",")))
    if any("." not in domain for domain in domains):
        raise ValueError("Priority domains must include a domain suffix")
    return domains


def domains_for_regions(domains: tuple[str, ...], regions: list[str]) -> tuple[str, ...]:
    region_suffixes = {region.lower() for region in regions}
    selected = tuple(domain for domain in domains if domain.rsplit(".", 1)[-1] in region_suffixes)
    return selected or domains


def matched_domain(host: str, domains: tuple[str, ...]) -> str | None:
    try:
        normalized = normalize_domain(host)
    except ValueError:
        return None
    return next((domain for domain in domains if normalized == domain or normalized.endswith("." + domain)), None)
