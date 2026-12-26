# Agent instructions

## Where you may write
- `snowflakedb/snowflake-connector-python` is read-only. Never push, open or merge PRs, comment,
  review, label, release, or dispatch workflows against it.
- If this checkout is a fork you own, you may push to that fork. This applies to
  the public repository. A checkout that also contains `.claude/rules/` or
  `.cursor/rules/` is an internal checkout, where those rules replace this
  permission.
- Do not create a fork, repository, or new remote during a task. If a push fails
  (missing permission, expired token, SSO), stop and report it; do not reroute
  the push to another destination.
- If the checkout is not a fork you own, or you cannot tell, ask before any push.

## Additional rules
If `.claude/rules/` exists, read it once, respecting each rule's `paths:` scope
and stated applicability. Use `.cursor/rules/` only if `.claude/rules/` is
absent, respecting its `globs`. Where those rules are stricter than this file,
the stricter rule applies.
