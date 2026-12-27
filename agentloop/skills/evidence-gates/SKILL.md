---
name: evidence-gates
description: "Use when deciding whether a candidate is truly confirmed, preparing or auditing independent review verdicts, or separating static confirmed from runtime validated evidence."
---

# Evidence Gates and Verdict Discipline

## Two review gates (code-enforced)

| Gate | Role | Question | Output |
|---|---|---|---|
| `candidate_review` | `verifier` | Is attacker-controlled reachability to the sink real in this exact code? | `verdict` with `decision=supported|rejected|unresolved` + verbatim citations |
| `record_review` | `record_verifier` | Does the evidence chain justify recording this as a finding? Re-read the decisive lines independently. | final `verdict`; candidate becomes `confirmed` only when both gates are `supported` |

- Verdicts must carry exact `file:line` citations copied from `read_code_slice`; the runtime verifies each quote verbatim against the frozen snapshot.
- `unresolved` is not a rejection and not a confirmation; say which observation is missing and what tool would obtain it.
- Never sign a verdict because a template or the candidate author says so; read the decisive code yourself.

## Candidate admission (all three required)

1. **Reachable** in production code; test-only routes and dev guards do not count.
2. **Attacker-controlled** data reaches the sink (or every write path to the value is attacker-controlled).
3. **New capability** for the attacker (reads another user's data, crosses a privilege boundary, changes state outside their rights, or executes code).

A candidate failing any gate is a hardening note, not a finding. Sanitizer scope must match the sink context; an HTML encoder guarding a URL or `basename()` guarding a traversal under a different base is itself a finding.

## Static confirmed vs runtime validated

- `confirmed` = two independent model gates passed on static source evidence. Same-model reviewer contexts can still share a blind spot.
- `runtime_validated=true` = code-driven differential in a hardened container: vulnerable PoC triggers expected exit/marker and trace hits every cited range; non-empty AST-valid fixed patch does not trigger, exits cleanly and still executes the cited neighborhoods. Only `role='reproducer'` via `verify_runtime` can write it.
- `runtime_validated=false` or absent never downgrades a static `confirmed`; report them as two columns and disclose coverage/assumption limits. `assumption_space_exhaustiveness` is always `not_proven`.

## Citation hygiene

- Cite 1–6 concise verbatim slices (1–3 lines each) per fact. Do not paste large blocks.
- When `report_fact` rejects a citation (`citation_rejected`), re-read the file and copy the exact lines; do not retry with guessed text.
- Links (`supports`, `refutes`, `derived_from`, `traces_to`) should reflect the logical relation to the target fact, not decoration.
