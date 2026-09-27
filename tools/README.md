# tools/rfc_tool.py — local RFC cache and search

Fetches the IETF's own plaintext RFCs directly
(`https://www.rfc-editor.org/rfc/rfcNNNN.txt`) with a plain HTTP GET, caches
them under `tools/rfcs/cache/` (gitignored), and provides line-accurate
commands for finding exactly the text you need -- table of contents, one
numbered section, or a grep with context and page-boilerplate stripped out.

This exists because generic "fetch this URL" tooling tends to go through a
rendering/pagination pipeline that, for a long plaintext document, keeps
returning the same front matter (title page + table of contents) instead of
the section you actually need, and gives no way to search across everything
you've already looked up. Downloading the raw text once and grepping it
locally sidesteps that entirely.

No third-party dependencies (stdlib only). Run it with `uv run` (per-project
convention -- see the `# /// script` block at the top of the file) or with
plain `python3`, interchangeably:

```sh
uv run tools/rfc_tool.py fetch --all      # fetch every RFC in rfcs/manifest.json
python3 tools/rfc_tool.py fetch 8445 8489 # fetch specific RFCs
python3 tools/rfc_tool.py list            # what's cached, with titles
python3 tools/rfc_tool.py toc 8445        # table of contents
python3 tools/rfc_tool.py section 8445 7.2.4   # print one numbered section verbatim
python3 tools/rfc_tool.py grep 8445 FINGERPRINT -C 2   # grep with context
python3 tools/rfc_tool.py search "FINGERPRINT mechanism MUST"  # across all cached RFCs
```

`tools/rfcs/manifest.json` is the curated, committed list of RFCs this
project cares about (with a one-line note on why); `tools/rfcs/cache/` is
the gitignored, re-fetchable download cache plus an auto-generated
`index.json`. Add a new RFC by appending an entry to the manifest, then
`fetch --all` (or fetch just that number) to pull it in.
