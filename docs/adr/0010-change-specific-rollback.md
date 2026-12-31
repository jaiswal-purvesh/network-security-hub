# 10. A rollback undoes one change

**Decision.** The way back is worked out from the change itself: the rule before, the rule after, and its place. The Hub never
loads an old configuration.

**Why.** Loading yesterday's configuration would also undo the work of everybody else since then. The snapshot before each
change is kept for comparison only.

**Consequence.** If somebody edited the rule after the deployment, the Hub refuses, because undoing the change would undo that
work as well.
