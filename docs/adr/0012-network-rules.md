# 12. The network rule is the unit of work, not the ticket

**Decision.** Every line of a ticket's table is a row in `ticket_rules`. A ticket without a table gets one rule from its own
fields, so everything that follows (validation, path, approval, POA, deployment, rollback) handles rules only.

**Decision.** A rule is recognised by the row reference of ServiceNow, then by its unchanged content. A line that matches
neither is a new rule.

**Why.** ServiceNow replaces all rows of a table on every edit, so references alone would renumber everything. Matching by position
or by similarity could hand the approval of one rule to another.

**Consequence.** A corrected typing error in an edited table shows as one rule removed and one added.
