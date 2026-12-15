import os
from urllib.parse import urlencode
from service.codescoring import validate_api_url
from service.funcs.utils.domains import normalize_domain


def defectdojo_origin(saved_url):
    value = saved_url or os.getenv("DEFECTDOJO_URL")
    if not value:
        return None
    try:
        return validate_api_url(value)
    except ValueError:
        return None


def endpoint_domains(project, base_url):
    groups = {}
    for endpoint in project.priority_endpoints:
        host = normalize_domain(endpoint.host)
        key = (host, endpoint.matched_domain)
        groups.setdefault(key, set()).add(endpoint.id)
    return [
        {"host": host, "matched_domain": domain, "endpoint_count": len(ids),
         "endpoints_url": base_url + "/api/v2/endpoints/?" + urlencode({"product": project.product_id, "host": host})
         if base_url and project.product_id else None}
        for (host, domain), ids in sorted(groups.items())
    ]
