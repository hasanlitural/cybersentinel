"""Bounded Sigma subset for audited Windows events. No query generation."""

from typing import Any

import yaml
from yaml import events

FIELDS = {
    "EventID",
    "TaskName",
    "TargetUserName",
    "SubjectUserName",
    "TargetDomainName",
    "IpAddress",
}
OPS = {
    "": str.__eq__,
    "startswith": str.startswith,
    "endswith": str.endswith,
    "contains": str.__contains__,
}


def load_yaml(data: bytes) -> dict:
    """Reject aliases, tags and duplicate keys before constructing plain values."""
    if len(data) > 32768:
        raise ValueError("Use one Sigma document up to 32 KiB.")
    try:
        text = data.decode("utf-8-sig")
        depth = 0
        for index, event in enumerate(yaml.parse(text, Loader=yaml.BaseLoader)):
            if (
                index >= 512
                or getattr(event, "anchor", None)
                or getattr(event, "tag", None)
            ):
                raise ValueError("Unsupported YAML tag, anchor or document size.")
            if isinstance(event, events.CollectionStartEvent):
                depth += 1
                if depth > 8:
                    raise ValueError("YAML nesting exceeds eight levels.")
            if isinstance(event, events.CollectionEndEvent):
                depth -= 1
        node = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError as exc:
        raise ValueError("Invalid or multiple YAML documents.") from exc

    def plain(item):
        if isinstance(item, yaml.ScalarNode):
            return item.value
        if isinstance(item, yaml.SequenceNode):
            return [plain(v) for v in item.value]
        if item is None or not isinstance(item, yaml.MappingNode):
            raise ValueError("Expected a Sigma document.")
        result = {}
        for key, value in item.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in result:
                raise ValueError("Use unique scalar YAML keys.")
            result[key.value] = plain(value)
        return result

    result = plain(node)
    if not result or not isinstance(result, dict):
        raise ValueError("Import one Sigma rule per YAML file.")
    return result


def validate(scope: Any) -> None:
    if (
        not isinstance(scope, dict)
        or scope.keys() != {"logsource", "detection"}
        or scope["logsource"] != {"product": "windows", "service": "security"}
    ):
        raise ValueError("Expected the Windows Security log source.")
    d = scope["detection"]
    if not isinstance(d, dict) or not (
        (d.keys() == {"selection", "condition"} and d["condition"] == "selection")
        or (
            d.keys() == {"selection", "filter", "condition"}
            and d["condition"] == "selection and not filter"
        )
    ):
        raise ValueError("Use selection or selection and not filter.")
    for name in d.keys() - {"condition"}:
        selection = d[name]
        if not isinstance(selection, dict) or not 1 <= len(selection) <= 8:
            raise ValueError("Provide 1–8 field tests per selection.")
        for key, values in selection.items():
            field, sep, op = key.partition("|")
            if (
                field not in FIELDS
                or op not in OPS
                or (sep and not op)
                or (field == "EventID" and sep)
            ):
                raise ValueError("Unsupported Sigma field or modifier.")
            options = values if isinstance(values, list) else [values]
            if not 1 <= len(options) <= 16:
                raise ValueError("Provide 1–16 alternatives per field.")
            for value in options:
                if field == "EventID" and type(value) is int:
                    value = str(value)
                if (
                    not isinstance(value, str)
                    or not value.strip()
                    or len(value) > 128
                    or not value.isprintable()
                    or any(c in value for c in "*?\\")
                ):
                    raise ValueError("Use short, printable literal Sigma values.")
                if field == "EventID" and not (
                    value.isascii()
                    and value.isdecimal()
                    and 0 < int(value) <= 65535
                    and str(int(value)) == value
                ):
                    raise ValueError("Invalid Security event ID.")
    if "EventID" not in d["selection"]:
        raise ValueError("Scope the selection to an EventID.")


def matches(scope: dict, event: dict) -> bool:
    extra = event.get("extra")
    if (
        event.get("parser") not in {"evtx", "json", "csv"}
        or not isinstance(extra, dict)
        or extra.get("Channel") != "Security"
    ):
        return False
    providers = [
        extra[key] for key in ("Provider", "SourceName", "ProviderName") if key in extra
    ]
    if not providers or any(
        p != "Microsoft-Windows-Security-Auditing" for p in providers
    ):
        return False
    fields = extra.get("EventData", extra)
    if not isinstance(fields, dict) or str(extra.get("EventID")) != event.get(
        "event_id"
    ):
        return False

    def selected(selection):
        for key, values in selection.items():
            field, _, op = key.partition("|")
            actual = event["event_id"] if field == "EventID" else fields.get(field)
            options = values if isinstance(values, list) else [values]
            if not isinstance(actual, str):
                return False
            folded = actual.casefold()
            if not any(OPS[op](folded, str(v).casefold()) for v in options):
                return False
        return True

    d = scope["detection"]
    return selected(d["selection"]) and ("filter" not in d or not selected(d["filter"]))
