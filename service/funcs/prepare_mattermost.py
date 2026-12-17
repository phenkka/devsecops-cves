from itertools import groupby
import re
from service.schemas import AlertMatch, CveAlertResult


def inline_code(value) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    delimiter = "`" * (longest + 1)
    return f"{delimiter} {text} {delimiter}"


def dependency_key(match: AlertMatch) -> tuple[str, str, tuple[str, ...]]:
    return match.component.name, match.component.version or "", tuple(sorted(set(match.fixed_versions)))


def project_line(match: AlertMatch) -> str:
    project = match.project
    parts = [inline_code(project.name)]
    if project.version_name:
        parts.append(inline_code(project.version_name))
    context = match.defectdojo
    if context.endpoints_url:
        parts.append(f"[Все ручки]({context.endpoints_url})")
    if context.error:
        parts.append(f"ДД {inline_code(context.check_status)}: {inline_code(context.error)}")
    return "  - " + " · ".join(parts)


def prepare_mattermost(cve: CveAlertResult) -> str:
    lines = [f"**🔎 {cve.cve}**", ""]
    summary = [
        f"Серьезность **{cve.severity or 'не определена'}**",
        f"Поиск {inline_code(cve.lookup_status)}",
    ]
    if cve.matches:
        summary.append(f"Проекты **{len({match.project.pk for match in cve.matches})}**")
    lines.append(" · ".join(summary))
    if not cve.matches:
        lines.extend(["", "_Совпадения с компонентами и проектами пока не найдены_"])
    matches = sorted(cve.matches, key=lambda match: (
        match.alert_priority != "high", dependency_key(match),
        match.project.name, match.project.version_name,
    ))
    for priority, group in groupby(matches, key=lambda match: match.alert_priority):
        title = "🔴 Высокий приоритет" if priority == "high" else "⚪ Обычный приоритет"
        lines.extend(["", f"**{title}**", ""])
        for (name, version, fixed_versions), projects in groupby(group, key=dependency_key):
            dependency = inline_code(f"{name} {version}" if version else name)
            if fixed_versions:
                dependency += " · исправлено в " + ", ".join(inline_code(value) for value in fixed_versions)
            lines.append(f"- {dependency}")
            lines.extend(dict.fromkeys(project_line(match) for match in projects))
    return "\n".join(lines)
