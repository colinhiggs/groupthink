# Groupthink

> **⚠️ Built with Claude Code, and extremely experimental.**
> The majority of this codebase was written with the help of
> [Claude Code](https://claude.com/claude-code). Initially as a way of 
> evaluating claude but it has turned out to be useful enough to publish.
> It has not had a security
> audit and has not been run in production anywhere. Treat it as a working
> prototype: read the code before you trust it, and don't point it at a
> production directory without your own review.

## What it does

Groupthink lets you define an LDAP group's membership as a **formula**
instead of a hand-maintained list — combining other groups, and other saved
expressions, with set operations (union, intersect, minus). An expression
can be built and previewed live against the real directory, then saved.
Once a folder of saved expressions has been given somewhere to publish to,
the evaluated result is written back into LDAP as a real group, either by
hand or on a schedule.

It supports multiple source and output directories, per-branch and
per-expression permissions with delegated sub-branches, OAuth2 sign-in
(Google / Microsoft) with a configurable join between provider identity and
directory entry, and a mock mode that needs no real LDAP server at all for
trying it out.

## Documentation

- **[Admin Guide](docs/admin-guide.md)** — installing, configuring, and
  running Groupthink: directory servers and branches, identity resolution,
  permissions, and publishing/scheduling.
- **[User Guide](docs/user-guide.md)** — building, saving, and managing set
  expressions day to day.
