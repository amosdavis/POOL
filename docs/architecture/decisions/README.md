# POOL Architecture Decisions (ADRs)

An **architecture decision record** is a work product that records one
architectural decision, the concerns it answers, the options rejected, and the
clause of an ISO standard that makes the decision *architectural* rather than
incidental. ISO/IEC/IEEE 42020:2019 clause 8.4.8 g) and h) name the activity,
and both are verified against
`papers/42020/text/075-8-4-8-capture-architecture-concepts-and-properties.md`:
*"Capture architecture decisions and architectural characteristics in the
specified form"* and *"Capture key architectural
concepts, properties of interest, rationales, conditions, constraints and
assumptions in the specified form."*

Under ISO/IEC/IEEE 42010 a decision record is the repository for **rationale**,
one of the seven architecture-description element types the standard enumerates
(element 7, "rationale", in `../architecture-description.md` §3). Two marks on
that sentence, both recorded in that file's §1 note: the enumeration into
**seven** and its clause number (`42010 5.3`) are carried from a secondary
account, because 42010's text is not on this machine; and 42020's Bibliography
entry [29] gives 42010 no year, so the `42010:2022` used across this directory
is the edition the tree means rather than one it evidences.

Two consequences follow, and both are why this directory is not a changelog:

1. **A decision with no rejected alternatives is not a decision.** 42020
   8.4.6 e) requires the tradeoffs to be characterised *"between and within
   proposed solutions"* and *"between these solutions and the status quo"* —
   the status quo counts as a candidate solution. Every ADR therefore names
   what it rejected and what about it failed.
2. **A decision with no clause is an implementation detail.** The
   "ISO clause that makes this architectural" section is what separates a
   decision that binds the architecture from a decision that only binds this
   commit.

## Index

| ADR | Decision | Concerns | Status | Date |
|-----|----------|----------|--------|------|
| [ADR-0001](ADR-0001-fixed-cipher-suite.md) | Fixed cipher suite, no negotiation; fail hard | C-01, C-04 | Accepted | 2026-12-08 |
| [ADR-0002](ADR-0002-os-named-directories.md) | Keep OS-named directories; carry layering in `model.toml` | C-09, C-11 | Accepted | 2026-12-08 |
| [ADR-0003](ADR-0003-iso-42010-conformance.md) | Constrain POOL to ISO/IEC/IEEE 42010, and say which clauses are verified | C-01, C-02, C-03, C-04, C-08, C-10 | Accepted | 2026-12-08 |
| [ADR-0004](ADR-0004-verify-by-behaviour.md) | Verify by behaviour, not by binary identity (the tenet T2 choice) | C-05, C-06, C-07 | Accepted | 2026-12-08 |
| [ADR-0005](ADR-0005-dependency-inversion-ports.md) | Cross-layer edges pass only through declared ports | C-09, C-11 | Accepted | 2026-12-08 |
| [ADR-0006](ADR-0006-scope-of-the-architecture-description.md) | The scope of the architecture description: one description, seven viewpoints, a conformance statement, and no framework | C-09, C-13, C-14, C-18 | Accepted | 2026-12-08 |

Concern ids are defined in [`../stakeholders.md`](../stakeholders.md) §2.

**The file is the record; both indexes are copies of it.** Each ADR
carries its own `**Concerns:**` header line, and that line is
authoritative. The table above and the table at
`../architecture-description.md` §5 are derived from it and are not
independently maintained, so a disagreement is resolved in favour of the
file and both copies are corrected in the same change.

This is not a convention invented here: it is the answer the tree already
gave. The two indexes had drifted from the files they claim to summarise —
ADR-0003 was indexed as answering `C-13, C-14` while its header names
`C-01, C-02, C-03, C-04, C-08, C-10`, ADR-0004's header names `C-07` and
neither index did, and ADR-0006 had no row in either. A concern is not
re-paired to an ADR because a concern was added; it is paired because that
ADR says so.

## Numbering

- `ADR-nnnn-slug.md`. Four digits, zero-padded. The slug is lower-case
  hyphenated and names the decision, not the file that implements it.
- Numbers are **monotonic and never reused.** A superseded ADR keeps its number
  and its status; it is never edited in place to say something else.
- The number is allocated in the same commit that creates the file, so the
  index in `../architecture-description.md` §5 and the index above are updated
  together with the file. A number with no file is a numbering error; a file
  with no number is unindexed and will not be found. ADR-0006 is the recorded
  instance of the second failure: the file existed on disk, and for one whole
  commit neither index named it.

## Status vocabulary

| Status | Meaning |
|--------|---------|
| **Proposed** | Written, awaiting a decision. May be edited in place. |
| **Accepted** | Decided and in force. Edits are additions, not reversals. |
| **Superseded by ADR-nnnn** | A later ADR replaced it. Keep the text; add the superseding id to the `Status` line and say what changed. |
| **Deprecated** | Neither in force nor replaced — the constraint it recorded no longer applies. Say why. |

Only these four. A fifth status means the vocabulary has grown and the rule
above needs revisiting.

## Template

Copy this block verbatim into `ADR-nnnn-slug.md`. Headings, order and the
bullet list under the title are fixed; the prose sections are free.

```markdown
# ADR-nnnn — <title>

- **Status:** Proposed
- **Date:** YYYY-MM-DD
- **Concerns:** C-nn, C-nn (from ../stakeholders.md)
- **Deciders:** Drake Davis

## Context

## Decision

## Consequences

## Alternatives rejected

## ISO clause that makes this architectural

## Evidence

## Related
```

### What each section must contain

- **Context** — the forcing function, stated as a fact about the repository or
  the build, with a path. Not the motivation; the constraint. If the context
  has no path in it, it is a preference.
- **Decision** — imperative, present tense, and short enough to quote from
  memory. "Add a port to `[ports]`", not "ports could be considered".
- **Consequences** — both directions. What becomes cheaper, what becomes more
  expensive, and what a future maintainer must now do that they did not do
  before. An ADR whose consequences are all good has not been thought through.
- **Alternatives rejected** — at least two, each with the repo fact that
  rejects it. The status quo is always one of them.
- **ISO clause that makes this architectural** — a real clause of 42020:2019,
  42010:2022, 42030:2019, 25010, 15288 or 12207, preferring one whose text is
  on disk. Where the clause number could not be checked against the standard's
  text, write the standard and the section by name and say *"clause number not
  verified"* rather than inventing one. 42020:2019's text is the only one on
  this machine (`C:/Users/adavi068/papers/42020/text/`, 133 clause files), so a
  42020 citation can always carry a path and a 42010 one never can.
- **Standard and year** — cite the edition by the name the standard's own
  bibliography gives it, and mark the year where no file on this tree carries
  it. That is every `42010:2022` and every `42030:2019`: 42020's Bibliography
  entries [29] and [30] name both standards **undated**. The mark is
  `../architecture-description.md` §1's note; do not restate it per ADR and do
  not silently rewrite either year.
- **Evidence** — `path` or `path:line` references that were verified before
  the file was written. Line numbers drift; re-check them when the ADR is next
  touched.
- **Related** — other ADRs, spec files and views under
  `../docs/architecture/`.

## Change log

Dated entries, newest first. A new ADR appends here; it does not rewrite an
earlier entry.

### 2026-12-08 — the clause rule applied to this file

- **The opening paragraph's 42010 claim is now sourced or marked.** It paired
  "ISO/IEC/IEEE 42010 clause 5.3" with "the seven element types" and gave 42010
  no subtitle at all. 42020's Bibliography entry [29] titles 42010 *Systems and
  software engineering — Architecture description* and gives it no year; 42020
  8.4.8 g) and h) name the ADR activity in words that carry no 42010 clause
  number, and both are on disk. The 42020 citation now leads and is verified
  against a path; the 42010 enumeration follows and is marked. No ADR text
  changed.
- **The template's clause rule gained an edition-year rule.** A standard cited
  with a year no file on this tree carries is cited with that year and the mark,
  pointing at `../architecture-description.md` §1's note. This is ADR-0003's
  Decision rule 1 extended from clause numbers to edition years, so every future
  ADR inherits it rather than rediscovering it.

### 2026-12-08

- **Indexed ADR-0006 and made the ADR files' own headers authoritative.**
  ADR-0006 (the scope of the description) had been written and accepted but
  had no row here and none in `../architecture-description.md` §5 — the
  file-with-no-number case the Numbering rule above warns about. Indexing it
  also exposed that both indexes had drifted from the files they summarise:
  ADR-0003 was listed as answering `C-13, C-14` and ADR-0004 as answering
  `C-05, C-06`, while their `Concerns:` headers name `C-01, C-02, C-03, C-04,
  C-08, C-10` and `C-05, C-06, C-07`. The headers were taken as the record,
  both indexes were corrected to them, and the Index section now says which
  of the three wins. No ADR text changed and no concern was re-paired.
- Created the ADR log and opened it with ADR-0001 to ADR-0005, the five
  decisions `../architecture-description.md` §5 already indexed. Before this
  change rationale lived in prose inside `overview.md`,
  `spec/SECURITY.md` §6.1 and `spec/RUNTIME_INTEGRITY.md` §3; those remain the
  authoritative statement of the *rule*, and these five record *why* it was
  chosen and what was rejected.
- Adopted the numbering rule, the four-value status vocabulary and the
  template above.
- Opened the log again with **ADR-0006** (the scope of the architecture
description): the sixth ADR, and the first record of *rationale for the
description itself* rather than for a choice inside it. It exists to close the
half of `../conformance.md` §2's Rationale row that said no artifact recorded
why the description has this scope; `../architecture-description.md` §5 and
the index above were updated in the same change, per the numbering rule.
