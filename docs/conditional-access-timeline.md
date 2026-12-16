# CA History: 2016-2026

The [full supplied research](./conditional-access-timeline-source.md) preserves
the supplied presentation conversion, dated July 29, 2026: 27 timeline entries, per-year
notes, current-status additions and the target-resource/token explanation.
Original source attribution is retained in that research snapshot; no original
slide URL was supplied.

**Years are the speaker's recollection, not official release dates.**
Status additions were supplied separately as research checked on December 14,
2026; they are not claims from the deck and are not independently certified by
the analyzer. Current Microsoft guidance and the
[five-year audit](./conditional-access-five-year-audit.md) take precedence.
In particular, distinguish a preview/introduction year from GA and retirement.
Existing approved-client enforcement continues despite its read-only transition.
Agent licensing still requires the complete prerequisites checked by the engine.

## Assistive-agent protections

Microsoft's [assistive-agent guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-assistive-agents)
describes the feature as preview. The [first documentation commit](https://github.com/MicrosoftDocs/entra-docs/commit/56bebdbe25897ea88e01248bc53086bd4af3085d)
is dated December 15, 2026 UTC. This is a documentation date, **not** a verified preview launch or GA date.
The history lookup records it separately from the supplied presentation.

## Shared engine lookup

The catalogue lives in the engine's
[`conditional-access-history.json`](../src/data/conditional-access-history.json).
[`searchConditionalAccessHistory`](../src/data/conditional-access-history.ts)
accepts keywords, an optional year and a result limit. The browser, MCP and future
adapters can reuse it; no MCP-only catalogue or lookup logic is maintained.
The Markdown engine export includes the data, API and complete source research.

The MCP's `search_history` tool delegates to that shared engine API.
`capolicyanalyzer://history` exposes the engine's full source reference, including
what Conditional Access actually protects. History never changes policy grading.

Example questions:

- "When was report-only introduced? Distinguish the recalled year from GA."
- "What Conditional Access features appeared in 2023?"
- "When did authentication strengths arrive, and when did they reach GA?"
- "Does Conditional Access target the client app or the access-token resource?"

The website offers copyable question buttons. These are prompts for your
connected AI assistant, not a website chatbot or an upload endpoint.
Use `get_engine_status` to confirm the MCP version and its source hashes before testing.
