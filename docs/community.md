# Community preparation

The description and announcements below are drafts. Two contributor issues
are open for [keyboard testing](https://github.com/hasanlitural/cybersentinel/issues/6)
and [independent authentication labels](https://github.com/hasanlitural/cybersentinel/issues/7).
No announcement was posted. The current repository description covers the desktop application. A Siftwarden About update is pending
because GitHub denied administrative changes. Respect community rules and
identify your role if sharing the project.

## Proposed GitHub description

Siftwarden offers offline desktop log analysis for defensive investigations. Explore events,
review evidence behind detection rules and compare statistical outliers.

Suggested topics include `blue-team`, `log-analysis`, `incident-response`,
`threat-detection`, `pyside6`, `python`, `sqlite` and `scikit-learn`.

## SOC exercise for reviewers

1. Create a separate training workspace. Import [demo.log.sample](demo.log.sample)
   with automatic parsing, built-in rules and a 5% anomaly tail.
2. Check the 40 synthetic events. Find `AUTH-001` and inspect records 33–37.
   The same address and account appear in five failures. Compare record 7,
   an isolated failure from a different source.
3. Follow `AUTH-004` to records 35–38. Record 38 shows an accepted password.
   Compare the evidence windows. A smaller subset supports the second rule.
   Review the T1110 and T1078 mappings as investigative leads.
4. Check the model flags separately. On the documented Python 3.12 environment,
   three records were flagged, including record 7. Investigate why an
   isolated event might be statistically unusual without matching either rule.
5. Record a new investigation for the sequence. Note what remains unknown,
   including whether the account holder authorized that session. Review
   [the report](example.html) before exporting. Use synthetic examples only
   when discussing results publicly.

The [roadmap](../ROADMAP.md) includes first-issue and help-wanted proposals.
For each accepted task, publish one focused issue with its acceptance check
and link the corresponding pull request. Retire proposals already addressed.

## GitHub announcement draft

Siftwarden's desktop beta includes a 40-event investigation exercise.
Can you follow a successful login back to its preceding failures using only
the keyboard? Try the exercise above and report where the evidence trail
becomes difficult to follow. Include your OS, display scaling and revision.

## LinkedIn draft

A successful login followed five failures. What would you verify before
classifying it as an incident? The Siftwarden desktop beta uses a synthetic
SSH history to explore that question offline. Feedback on the evidence needed
for a shift handoff would be useful.
https://github.com/hasanlitural/cybersentinel

## Reddit draft

**How would you teach the difference between an outlier and a rule match?**

The Siftwarden sample has an isolated failure and a later cluster followed
by a successful login. Try comparing event 7 with events 33–38. Which fields
would you want visible side by side? Please use the supplied synthetic data
if you share screenshots.
https://github.com/hasanlitural/cybersentinel/blob/main/docs/community.md

## Defensive security community draft

Review request for SOC educators. Siftwarden's offline exercise links
two authentication rules to overlapping evidence. Would your students
understand why the second rule cites fewer failures? Feedback on the
window explanation and benign alternatives is welcome. Please keep actual
case material private.
https://github.com/hasanlitural/cybersentinel/blob/main/docs/detection.md
