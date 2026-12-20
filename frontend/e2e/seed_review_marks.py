"""Synthetic review marks for the 보고 page scale measurement (report-scale.spec.ts).

Writes ``count`` active marks (status ``relevant``, the first ``included`` in the report) on
artifact ids no row has, each with its first history version, straight into a case DB the API
created. Measurement input only: never real evidence and never a product write path.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sqlite3


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("database")
    parser.add_argument("case_id")
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--included", type=int, required=True)
    args = parser.parse_args()
    start = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    connection = sqlite3.connect(args.database)
    try:
        verdict = "status_by" in {row[1] for row in connection.execute("PRAGMA table_info(review_mark)")}
        marks = []
        history = []
        for number in range(args.count):
            at = (start + dt.timedelta(seconds=number)).isoformat()
            citation = f"synthetic-mark-{number}"
            target = str(1_000_000 + number)
            included = int(number < args.included)
            marks.append((citation, args.case_id, target, included, at, at, *(("합성 검토자", at) if verdict else ())))
            history.append((args.case_id, citation, target, at))
        verdict_columns = ", status_by, status_at" if verdict else ""
        verdict_values = ", ?, ?" if verdict else ""
        with connection:
            connection.executemany(
                "INSERT INTO review_mark (citation_id, case_id, target_type, target_id, status, note, include_in_report, "
                f"reviewer, created_at, updated_at{verdict_columns}) "
                f"VALUES (?, ?, 'artifact', ?, 'relevant', '합성 대량 검토', ?, '합성 검토자', ?, ?{verdict_values})",
                marks,
            )
            connection.executemany(
                "INSERT INTO review_mark_history (case_id, review_citation_id, target_type, target_id, version, "
                "changed_at, actor, changed_fields_json) VALUES (?, ?, 'artifact', ?, 1, ?, '합성 검토자', "
                "'[\"status\", \"note\", \"include_in_report\"]')",
                history,
            )
    finally:
        connection.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
