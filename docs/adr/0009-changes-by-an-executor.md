# 9. Only a separate process can change a firewall

**Decision.** The web application and the worker can only read. A third process, the executor, takes released deployments from
its own queue, holds the only identity that may read the credential for changes, and runs one change at a time.

**Why.** The web application is the part that people can reach. If it is taken over, it must not be able to change a firewall.
It can ask, but the executor checks the approvals in the database again and refuses content that nobody approved.

**What the database adds.** Triggers refuse a decision by the requester, a second decision by one person, a release without
approvals, and the status "deployed" without a verified deployment. A fault in the application cannot get around them.

**What it does not cover.** Somebody who can write to the database as its owner can forge approvals. The audit log shows gaps,
and a copy of its head outside the database exposes a rewritten chain.

**Never twice.** A write is not repeated after a lost connection or a crash, because nobody knows whether Panorama acted. The
change becomes "Needs attention", and a person looks.
