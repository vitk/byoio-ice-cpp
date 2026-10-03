# Agent rules — byoio-ice-cpp

## RFC lookups

When you need an RFC's exact wording (a specific section, an attribute's
wire format, a MUST/SHOULD requirement) while working in this repo, use
`tools/rfc_tool.py` instead of a generic web-fetch tool:

- `python3 tools/rfc_tool.py list` — see what's already cached, with real
  titles.
- `python3 tools/rfc_tool.py fetch <NNNN>` (or `--all` for every RFC in
  `tools/rfcs/manifest.json`) — cache an RFC's plaintext locally.
- `python3 tools/rfc_tool.py toc <NNNN>` — table of contents.
- `python3 tools/rfc_tool.py section <NNNN> <dotted-id>` — print one
  numbered section verbatim, e.g. `section 8445 7.2.4`.
- `python3 tools/rfc_tool.py grep <NNNN> <pattern> [-C N]` /
  `search <pattern>` — regex search within one or across all cached RFCs,
  with running page headers/footers/form-feeds stripped out.

Generic URL-fetch tools tend to re-render/paginate long RFCs and keep
returning the same front matter instead of the section actually needed.
Prefer `rfc_tool.py` for anything beyond a one-off fact check, especially
when an exact quote is needed (e.g. confirming a MUST/SHOULD) or when
searching across multiple RFCs. Full usage: `tools/README.md`.

If an RFC you need isn't yet in `tools/rfcs/manifest.json`, add it there
with a one-line note on why it's relevant, then fetch it, so the manifest
stays the authoritative list for future sessions.

## Fix verification discipline

Lessons from a repo recheck that found several prior "fixed" P1/P2 items
were incomplete, inconsistent, or had introduced a new bug of their own:

- When fixing a bug in one of several duplicated/parallel implementations
  (e.g. the same response-validation check across `StunClientTransaction`/
  `TurnClient`/`CheckClientTransaction`), grep for all sibling
  implementations and apply the identical fix to each one before
  considering the fix complete. Fixing and testing only one instance is
  the single most common way a fix ships incomplete.
- Validate a fix via the exact end-to-end workflow a consumer would use
  (e.g. actually compile and link a pkg-config consumer with the
  documented command), not just that the underlying mechanism or config
  output looks correct in isolation.
- When a fix bounds/caps a failure mode (e.g. turning an infinite retry
  loop into a bounded one), explicitly check whether the cap can itself
  cause a false failure in an edge case (e.g. sampling-with-replacement
  under near-full occupancy) rather than just confirming the original
  hang/crash is gone.
- When an RFC citation grounds a fix, read sibling clauses in the same
  section/section family (not just the clause the bug report pointed at)
  for related MUST/SHOULD rules that interact with the same mechanism --
  e.g. a rule about verifying an integrity attribute and a separate rule
  about ignoring attributes beyond it are easy to find one of and miss
  the other.
- If a fix is deliberately scoped down (a known limitation left for
  later), say so explicitly in any summary of "what's fixed" -- don't let
  the caveat get dropped and the item reported as closed.
