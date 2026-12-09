"""Run a Sigma rule over log events in SQLite."""

import copy
import json
import re
import sqlite3
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.types import SigmaExists, SigmaNull

from tools.readers import Event

ROW = "_event"  # number of the event, from 1


def columns(events: list[Event]) -> dict[str, str]:
    """The SQLite column of each field name. SQLite ignores case in column names.

    Sysmon spells one field two ways in different events (SourceProcessGUID, SourceProcessGuid):
    both go into one column. auditd writes one value twice in a record, as a number and as a
    name (syscall=59, SYSCALL=execve): the second spelling gets a column of its own.
    """
    spellings: dict[str, list[str]] = {}  # lower-case name -> spellings in order of appearance
    together = set()  # lower-case names spelled two ways within one event
    for event in events:
        seen: dict[str, str] = {}
        for name in event:
            low = name.lower()
            names = spellings.setdefault(low, [])
            if name not in names:
                names.append(name)
            if seen.setdefault(low, name) != name:
                together.add(low)
    result = {}
    for low, names in spellings.items():
        for i, name in enumerate(names):
            result[name] = f"{name}_{i}" if low in together and i else names[0]
    return result


class MultivalueBackend(sqliteBackend):
    """A field with {} in its name comes from a JSON array and holds a JSON list.

    As in Splunk, the field matches when one of its values matches. json_each turns the list
    into rows, and the condition is tested on each of them.
    """

    VALUE = "__value__"

    def escape_and_quote_field(self, field: str) -> str:
        if field == self.VALUE:
            # json_each gives the value without a column type: CAST lets 443 match "443"
            return "CAST(value AS TEXT) COLLATE NOCASE"
        return super().escape_and_quote_field(field)

    def convert_condition_field_eq_val(self, cond, state):
        # null and exists test the field itself, which is NULL when the array is absent or empty
        if (
            not cond.field
            or "{}" not in cond.field
            or isinstance(cond.value, SigmaNull | SigmaExists)
        ):
            return super().convert_condition_field_eq_val(cond, state)
        array = self.escape_and_quote_field(cond.field)
        one = copy.copy(cond)
        one.field = self.VALUE
        test = super().convert_condition_field_eq_val(one, state)
        return f"EXISTS (SELECT 1 FROM json_each({array}) WHERE {test})"


def run(rule_path: Path, events: list[Event]) -> list:
    """Events the rule matches, or the result rows of a correlation rule."""
    rule = SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    fields = columns(events)
    # pySigma writes the SQL; the Sysmon pipeline turns category process_access into EventID=10.
    pipeline = sysmon_pipeline()
    moved = {name: column for name, column in fields.items() if column.lower() != name.lower()}
    if moved:
        pipeline += ProcessingPipeline(
            items=[ProcessingItem(FieldMappingTransformation(moved), identifier="own_columns")]
        )
    # Correlation windows are counted on _time, the field the readers set.
    (query,) = MultivalueBackend(pipeline, timestamp_field="_time").convert(rule)

    stored: dict[str, list[str]] = {}  # lower-case column -> field names it holds
    for name, column in fields.items():
        stored.setdefault(column.lower(), []).append(name)

    db = sqlite3.connect(":memory:")
    # SQLite has the REGEXP operator but no function behind it. |re in a rule needs one.
    db.create_function(
        "REGEXP",
        2,
        lambda pattern, value: value is not None and re.search(pattern, value) is not None,
    )
    db.execute(f'CREATE TABLE logs ("{ROW}" INTEGER PRIMARY KEY)')
    db.executemany("INSERT INTO logs VALUES (?)", [(n,) for n in range(1, len(events) + 1)])
    # A table holds at most 2000 columns, and a JSON log with request bodies has more fields.
    # So a column is added only when the query asks for it.
    while True:
        try:
            cursor = db.execute(query)
            break
        except sqlite3.OperationalError as error:
            missing = re.fullmatch(r"no such column: (.+)", str(error))
            if not missing:
                raise
            column = missing[1]
            quoted = column.replace('"', '""')
            # Sigma matches strings case-insensitively; NOCASE makes "=" do the same.
            db.execute(f'ALTER TABLE logs ADD COLUMN "{quoted}" TEXT COLLATE NOCASE')
            # A field absent from every event, like a0 of EXECVE in a log of PATH records,
            # stays NULL, and that part of the rule does not match.
            names = stored.get(column.lower(), [])
            values = []
            for n, event in enumerate(events, 1):
                value = next((event[name] for name in names if name in event), None)
                if value is not None:
                    values.append((json.dumps(value) if isinstance(value, list) else value, n))
            db.executemany(f'UPDATE logs SET "{quoted}" = ? WHERE "{ROW}" = ?', values)
    found = [dict(zip([d[0] for d in cursor.description], row, strict=True)) for row in cursor]
    if found and ROW in found[0]:
        return [events[row[ROW] - 1] for row in found]
    return found
