"""The JSON reader and rules on fields from JSON arrays.

The expected events are those Splunk returns for the same rules on the same lines.
"""

from pathlib import Path

import pytest

from tools import replay
from tools.readers import json_events

LINES = [
    (
        '{"n": 1, "verb": "create", "ratio": 1.50, "responseStatus": {"code": 201},'
        ' "user": {"username": "alice", "groups": ["system:masters", "system:authenticated"]},'
        ' "requestObject": {"spec": {"containers": ['
        '{"image": "nginx", "securityContext": {"privileged": false}},'
        ' {"image": "evil", "securityContext": {"privileged": true}}]}},'
        ' "requestReceivedTimestamp": "2023-12-13T15:48:34.794464Z"}'
    ),
    '{"n": 2, "verb": "get", "user": {"username": "bob", "groups": ["system:authenticated"]}}',
    '{"n": 3, "verb": "list", "user": {"username": "carol"}}',
    '{"n": 4, "verb": "delete", "user": {"username": "dave", "groups": []}}',
    '{"n": 5, "verb": "create", "user": {"username": "erin", "groups": ["System:Masters"]}}',
    (
        '{"n": 6, "verb": "create", "user": {"groups": ["system:serviceaccounts"]},'
        ' "requestObject": {"spec": {"containers": [{"image": "web",'
        ' "ports": [{"containerPort": 80}, {"containerPort": 443}]}]}}}'
    ),
    '{"n": 7, "verb": "patch", "note": null, "user": {"groups": ["grp1", "grp2", "grp3"]}}',
]

RULE = """
title: Test
logsource:
    product: kubernetes
    service: audit
detection:
{detection}
"""


def read(tmp_path: Path) -> list:
    path = tmp_path / "audit.json"
    path.write_text("\n".join(LINES) + "\n\n", encoding="utf-8")
    return list(json_events(path, time_field="requestReceivedTimestamp"))


def write_rule(tmp_path: Path, detection: str) -> Path:
    rule = tmp_path / "rule.yml"
    rule.write_text(RULE.format(detection=detection), encoding="utf-8")
    return rule


def test_field_names_and_values(tmp_path: Path) -> None:
    first, _, _, fourth, _, sixth, seventh = read(tmp_path)
    assert first["_time"] == "2023-12-13T15:48:34.794464Z"
    assert (first["verb"], first["user.username"]) == ("create", "alice")
    assert (first["responseStatus.code"], first["ratio"]) == ("201", "1.50")
    assert first["user.groups{}"] == ["system:masters", "system:authenticated"]
    assert first["requestObject.spec.containers{}.image"] == ["nginx", "evil"]
    privileged = first["requestObject.spec.containers{}.securityContext.privileged"]
    assert privileged == ["false", "true"]
    assert sixth["requestObject.spec.containers{}.ports{}.containerPort"] == ["80", "443"]
    assert seventh["note"] == "null"
    assert "user.groups{}" not in fourth
    assert "_time" not in seventh


@pytest.mark.parametrize(
    ("selection", "expected"),
    [
        ("verb: create", [1, 5, 6]),
        ("user.groups{}: system:masters", [1, 5]),
        ("user.groups{}|contains: masters", [1, 5]),
        ("user.groups{}: '*:masters'", [1, 5]),
        ("user.groups{}|startswith: grp", [7]),
        ("user.groups{}|all: [system:masters, system:authenticated]", [1]),
        ("user.groups{}: [grp2, system:serviceaccounts]", [6, 7]),
        ("user.groups{}|re: '^system:m'", [1]),
        ("requestObject.spec.containers{}.ports{}.containerPort: 443", [6]),
        ("responseStatus.code: 201", [1]),
        ("ratio: '1.50'", [1]),
        ("note: 'null'", [7]),
        # the values of one container are not kept together, as in Splunk
        (
            (
                "requestObject.spec.containers{}.image: nginx\n"
                "        requestObject.spec.containers{}.securityContext.privileged: 'true'"
            ),
            [1],
        ),
    ],
)
def test_rule_on_array_fields(tmp_path: Path, selection: str, expected: list[int]) -> None:
    rule = write_rule(tmp_path, f"    selection:\n        {selection}\n    condition: selection")
    assert [int(e["n"]) for e in replay.run(rule, read(tmp_path))] == expected


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("selection and not filter", [3, 4, 5, 6, 7]),
        ("selection and not empty", [1, 2, 5, 6, 7]),
    ],
)
def test_rule_negated_on_array(tmp_path: Path, condition: str, expected: list[int]) -> None:
    rule = write_rule(
        tmp_path,
        "    selection:\n        verb: '*'\n"
        "    filter:\n        user.groups{}: system:authenticated\n"
        "    empty:\n        user.groups{}: null\n"
        f"    condition: {condition}",
    )
    assert [int(e["n"]) for e in replay.run(rule, read(tmp_path))] == expected


def test_more_fields_than_columns(tmp_path: Path) -> None:
    # SQLite allows 2000 columns. The replay adds only the columns the rule needs.
    path = tmp_path / "wide.json"
    fields = ", ".join(f'"f{i}": {i}' for i in range(2500))
    path.write_text(f'{{"verb": "get", {fields}}}\n', encoding="utf-8")
    rule = write_rule(tmp_path, "    selection:\n        f2499: 2499\n    condition: selection")
    (event,) = replay.run(rule, list(json_events(path, time_field="time")))
    assert event["verb"] == "get"
