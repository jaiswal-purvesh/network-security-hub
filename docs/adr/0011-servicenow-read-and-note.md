# 11. ServiceNow is read, and only a work note is written

**Decision.** The connector offers four things: check, read requested items, add a work note, look for a work note. Fields are
found through a map that administrators keep, not through names in the code. The status of the work in the Hub is a
separate field from the ticket's state.

**Why.** Closing or fulfilling a ticket belongs to a workflow that nobody has approved yet. A connector that cannot do it is safer
than a permission that says it must not. Order forms differ in every company, and their questions get renamed.

**Consequence.** A new order form needs a change in the map. Several order forms with different question names for
the same detail need one common name, or a later extension of the map.
