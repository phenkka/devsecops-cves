import re
from service.schemas import CveRequestResult


def inline_code(value) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    delimiter = "`" * (longest + 1)
    return f"{delimiter} {text} {delimiter}"


def prepare_mattermost(result: CveRequestResult) -> str:
    if result.alert is None:
        raise ValueError("Request has no prepared alert")
    lines = ["## Результат проверки CVE", f"**Заявка** {inline_code(result.request_id)}"]
    for cve in result.alert.cves:
        lines.extend([
            "", f"### {cve.cve}",
            f"**Серьезность** {inline_code(cve.severity or 'сведения отсутствуют')}",
            f"**Результат поиска** {inline_code(cve.lookup_status)}",
        ])
        if cve.issues:
            lines.append("**Уточнения источников** " + " · ".join(inline_code(issue) for issue in cve.issues))
        if not cve.matches:
            lines.append("Совпадения с компонентами и проектами пока не найдены")
        matches = sorted(cve.matches, key=lambda match: (
            match.alert_priority != "high", match.project.name, match.project.version_name,
            match.component.name, match.component.version or "",
        ))
        for match in matches:
            lines.extend([
                "",
                f"**Проект** {inline_code(match.project.name)}",
                f"**Версия проекта** {inline_code(match.project.version_name)}",
                f"**Приоритет алерта** {inline_code(match.alert_priority)}",
                f"**Зависимость** {inline_code(match.component.name)}",
                f"**Версия зависимости** {inline_code(match.component.version or 'сведения отсутствуют')}",
            ])
            if match.component.purl:
                lines.append(f"**PURL** {inline_code(match.component.purl)}")
            if match.component.technology:
                lines.append(f"**Технология** {inline_code(match.component.technology)}")
            paths = dict.fromkeys(file.path for location in match.locations for file in location.files or [])
            if paths:
                lines.append("**Файлы** " + ", ".join(inline_code(path) for path in paths))
            if match.fixed_versions:
                lines.append("**Исправленные версии** " + ", ".join(inline_code(value) for value in match.fixed_versions))
            if match.deployed_regions:
                lines.append("**Регионы** " + ", ".join(match.deployed_regions))
            if match.external is not None:
                lines.append(f"**EXTERNAL** {inline_code(str(match.external).lower())}")
            context = match.defectdojo
            if context.product_url:
                lines.append(f"[Проект в ДД]({context.product_url})")
            for domain in context.matching_domains:
                label = inline_code(domain.host)
                lines.append(f"**Совпавший домен** {label}")
                if domain.endpoints_url:
                    lines.append(f"[Конечные точки]({domain.endpoints_url})")
            if context.error:
                lines.append(f"**Проверка ДД** {inline_code(context.check_status)} · {inline_code(context.error)}")
            if context.using_previous_result:
                lines.append("Для ДД используются ранее сохраненные сведения")
    return "\n".join(lines)
