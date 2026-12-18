from itertools import groupby
import re
from service.schemas import AlertMatch, CveAlertResult


def inline_code(value) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    delimiter = "`" * (longest + 1)
    return f"{delimiter} {text} {delimiter}"


def dependency_key(match: AlertMatch) -> tuple[str, str, str, tuple[str, ...]]:
    component = match.component
    fixed_versions = tuple(sorted(set(match.fixed_versions)))
    return component.name, component.version or "", component.package_url or "", fixed_versions


def project_line(match: AlertMatch) -> str:
    parts = [f"📁 {inline_code(match.project.name)}"]
    context = match.defectdojo
    if context.asset_url:
        parts.append(f"[Тык]({context.asset_url})")
    if context.error:
        parts.append(f"ДД {inline_code(context.check_status)}: {inline_code(context.error)}")
    return " · ".join(parts)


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
        lines.extend(["", "_В проектах CodeScoring совпадений по этой CVE не найдено_"])
    matches = sorted(cve.matches, key=lambda match: (
        match.alert_priority != "high", dependency_key(match),
        match.project.name,
    ))
    for priority, group in groupby(matches, key=lambda match: match.alert_priority):
        title = "🔴 Высокий приоритет" if priority == "high" else "⚪ Обычный приоритет"
        lines.extend(["", f"**{title}**"])
        for (name, version, package_url, fixed_versions), projects in groupby(group, key=dependency_key):
            label = f"{name} {version}" if version else name
            dependency = [f"📦 {inline_code(label)}"]
            if package_url:
                dependency.append(f"[Тык]({package_url})")
            if fixed_versions:
                versions = ", ".join(inline_code(value) for value in fixed_versions)
                dependency.append(f"(испр. в {versions})")
            project_lines = dict.fromkeys(project_line(match) for match in projects)
            lines.extend(["", "  \n".join([" · ".join(dependency), *project_lines])])
    return "\n".join(lines)
