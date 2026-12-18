---
name: anti-vibe-coding
description: Require a reproducible test and change rationale for implementation and refactoring.
---
Start from an observable failure or a user workflow. Trace one record across the
interface, worker and persistence boundary. Capture the smallest reproducer.
Describe the expected result, evidence and limits before changing the code.
Check for existing functions and avoid adding a second path with different
semantics. Explain additional dependencies in the review.

Run a targeted negative control and the successful path with pytest. Confirm the
assertions fail on the defect. Keep production assets separate from fixtures.
Check Ruff and type errors, review the complete diff and record tradeoffs in
PROGRESS.md. A compile-only result, unexplained exception or relaxed assertion
cannot close a defect. Apply anti-ai-slop and the relevant domain skill.
