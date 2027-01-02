# The network map

The Hub finds the path of a rule from two sources:

- **The firewalls.** Interfaces, zones, active routes and NAT rules are read with every synchronisation (`show interface all`,
  `show routing route`, or `show advanced-routing route`). Nothing is changed on them.
- **An Excel file** with VNets, VPCs, transit networks and sites: subnets, route tables, NSG and security group rules.

Both are under **Network Inventory**. Reading Azure and AWS directly is the next step. It will fill the same tables.

## Import a file

1. Network Inventory > Import networks > **Download the empty file**. The sheet Help explains every column.
2. Fill it in and choose it. The Hub checks it and lists every mistake with its row.
3. Save. One mistake, and nothing is saved.

A network replaces the one with the same name. Networks that are not in the file stay.

`docs/examples/network-map-example.xlsx` fits the simulated firewalls and tickets. Import it with **This is dummy data for testing**.
Dummy data is used for simulated tickets only, and production refuses it.

## How a path is found

Source subnet and its NSG > its route table > firewall, with NAT > next route, and so on > destination subnet and its NSG.
Then the same for the way back.

- The longest prefix wins. Two equal routes with different next hops leave the way open: "Not known".
- A route that covers only a part of the destination, a next hop the Hub does not know, or a firewall without routes: "Not known".
- A route to nowhere, a loop, or a private address called from the internet: "No path".
- Two firewalls of a high-availability pair count as one.
- If another firewall sees the answer than the request, the report warns.

**Network Inventory > Find a path** answers for any two addresses. Nothing is saved.

## Limits

- Filters on subnets in the middle of a path are not checked, only those of the source and the destination.
- A VPN tunnel is followed only when both ends are known to the Hub.
- Policy-based forwarding, ECMP, SD-WAN and traffic between virtual systems are not worked out.
- IPv6 is understood in addresses, but a path needs IPv6 routes on the map.
- The commands follow the PAN-OS documentation. They have only run against the simulator.
