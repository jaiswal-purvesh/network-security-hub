# 4. Dummy data comes from a simulator, through the real connector

**Decision.** Dummy firewalls are not inserted into the database. `simulators/panos` answers the PAN-OS XML API, and the
normal connector, worker and synchronisation read from it.

**Why.** Everything between the network and the screen is the code that will read a real Panorama. The answers follow
Palo Alto's documentation and pan-os-python, so they prove the Hub's logic, not Palo Alto's behaviour.

**Labels.** `data_origin` is set on the server when the simulator is registered. No API field changes it, the address of a
simulated integration is fixed, and production refuses to start with a simulator configured.

**Consequence.** Before real data is loaded, remove the simulated integrations, or start with an empty database.
