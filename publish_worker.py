"""
The command a scheduler runs.

Fire this often and dumbly — every few minutes — from whatever schedules things
on the host. It asks the database which output locations are due and publishes
those; if none are, it does nothing and exits.

    Linux (cron):
        */5 * * * *  /srv/setbuilder/.venv/bin/python -m publish_worker

    Linux (systemd timer):
        ExecStart=/srv/setbuilder/.venv/bin/python -m publish_worker
        OnCalendar=*:0/5

    Windows (Task Scheduler):
        Program:   C:\\setbuilder\\.venv\\Scripts\\python.exe
        Arguments: -m publish_worker
        Start in:  C:\\setbuilder

Deliberately not a daemon. Supervision, restart-after-crash and logging are
things the host's scheduler already does well, and a tick loop of our own would
mean owning catch-up rules and daylight saving for no gain. It also means the
scheduler's own failure is visible: if this stops being run, cron or systemd
says so, whereas an application that schedules itself goes quiet in exactly the
same way whether it is idle or dead.

How often a location is published is *not* configured here — that lives in the
database, per location, and is edited on the admin page. This decides nothing
except when to ask.

Exit status is 0 when everything that ran succeeded, 1 otherwise, so a scheduler
that reports failures reports these.
"""

import argparse
import json
import logging
import sys

import config
import db
import publish
import store

log = logging.getLogger("publish_worker")


def _describe(location, state):
    interval = state["interval_seconds"]
    every = f"every {interval}s" if interval else "not scheduled"
    return f"{location['label']} ({location['base_dn']}) — {every}, {state['reason']}"


def run(argv=None):
    parser = argparse.ArgumentParser(
        description="Publish output locations that are due.")
    parser.add_argument("--all", action="store_true",
                        help="publish every location, due or not")
    parser.add_argument("--location", type=int, action="append", default=[],
                        metavar="ID", help="publish this location (repeatable)")
    parser.add_argument("--dry-run", action="store_true",
                        help="report what would change without writing")
    parser.add_argument("--allow-bulk-delete", action="store_true",
                        help="permit a run that would delete an implausible amount")
    parser.add_argument("--list", action="store_true",
                        help="show what is due and exit without publishing")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s")

    db.bootstrap()
    conn = db.connect()
    try:
        if args.location:
            chosen = [store.get_output_location(conn, i) for i in args.location]
        elif args.all:
            chosen = store.list_output_locations(conn)
        else:
            chosen = store.due_locations(conn)

        if args.list or args.verbose:
            for location in store.list_output_locations(conn):
                state = store.schedule_state(conn, location["id"])
                log.info("%s%s", "DUE  " if state["due"] else "     ",
                         _describe(location, state))
        if args.list:
            return 0

        if not chosen:
            log.info("Nothing due.")
            return 0

        ids = [location["id"] for location in chosen]
        log.info("Publishing %d location%s: %s", len(ids), "" if len(ids) == 1 else "s",
                 ", ".join(location["label"] for location in chosen))

        if args.dry_run:
            # One preview covering them all, so the source directory is read
            # once and every location is compared against the same snapshot.
            result = publish.preview(conn)
            result["locations"] = [r for r in result["locations"]
                                   if r["location_id"] in set(ids)]
            failed = any(r["error"] for r in result["locations"])
        else:
            result = publish.apply(conn, location_ids=ids,
                                   allow_bulk_delete=args.allow_bulk_delete)
            conn.commit()
            failed = result["totals"]["errors"] or result["totals"]["refused"]

        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            _report(result, dry_run=args.dry_run)
        return 1 if failed else 0
    finally:
        conn.close()


def _report(result, dry_run):
    for location in result["locations"]:
        if location.get("skipped"):
            log.info("%s: skipped — %s", location["label"], location["skipped"])
            continue
        if location.get("refused"):
            log.error("%s: refused — %s", location["label"], location["refused"])
            continue
        if location["error"]:
            log.error("%s: %s", location["label"], location["error"])
            continue
        if dry_run:
            log.info("%s: would create %d, update %d, delete %d",
                     location["label"], len(location["create"]),
                     len(location["update"]), len(location["delete"]))
        else:
            counts = location.get("counts") or {}
            log.info("%s: created %d, updated %d, deleted %d", location["label"],
                     counts.get("created", 0), counts.get("updated", 0),
                     counts.get("deleted", 0))
        for warning in location["warnings"]:
            log.warning("%s: %s", location["label"], warning)


def main():
    config.current()          # fail early and clearly on a bad configuration
    sys.exit(run())


if __name__ == "__main__":
    main()
