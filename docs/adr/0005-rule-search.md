# 5. Addresses and ports of rules are worked out during synchronisation

**Decision.** Each rule stores the addresses and ports it covers as PostgreSQL multiranges, next to the names. IPv4 and
IPv6 share one number line. Negated rules store the complement.

**Why.** "Which rules cover 10.1.2.3?" then is one indexed comparison. Names mean different things in different device
groups, so resolving them at search time would be slow and easy to get wrong.

**Cost.** A synchronisation does more work. With 20,000 rules, 20,000 objects and 200 firewalls the Hub's own share took
about 30 to 60 seconds on a test machine. The time Panorama needs to answer comes on top.
