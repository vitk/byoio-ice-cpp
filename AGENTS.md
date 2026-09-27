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
