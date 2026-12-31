# 6. Findings are identified by rule and check

**Decision.** The database allows one finding for each pair of rule and check. An assessment updates it, marks it as fixed
when the problem is gone, and opens it again when it returns.

**Why.** Repeated scans must not create duplicates, and work that people did on a finding must survive them.

**Consequence.** If a rule gets a new UUID, for example because it was deleted and created again, it is a new rule with new
findings. The old ones are marked as fixed because the rule was removed.
