"""Writes docs/examples/network-map-example.xlsx: dummy networks that fit the simulated firewalls and tickets.

    python simulators/network_example.py
"""

from pathlib import Path

import openpyxl

TARGET = Path(__file__).resolve().parents[1] / "docs" / "examples" / "network-map-example.xlsx"
MUM, DMZ = "MUM-DC1-FW01", "MUM-DMZ-FW01"
SHEETS = {
    "Networks": [
        ("Name", "Cloud", "Account", "Region", "Environment"),
        ("Mumbai data centre", "On premises", "", "Mumbai", "Production"),
        ("Pune data centre", "On premises", "", "Pune", "DR"),
        ("Branch WAN", "On premises", "", "India", "Production"),
        ("uat-databases", "On premises", "", "Bengaluru", "UAT"),
        ("vnet-hub", "Azure", "sub-example-hub", "centralindia", "Production"),
        ("vnet-datalake", "Azure", "sub-example-data", "centralindia", "Production"),
        ("vpc-mobile", "AWS", "000000000001", "ap-south-1", "Production"),
        ("vpc-mobile-uat", "AWS", "000000000002", "ap-south-1", "UAT"),
        ("vpc-testing", "AWS", "000000000003", "ap-south-1", "Production"),
        ("tgw-mumbai", "AWS", "000000000001", "ap-south-1", ""),
    ],
    "Subnets": [
        ("Network", "Name", "CIDR", "Route table", "Security group", "Environment", "Application", "System"),
        ("Mumbai data centre", "payments-app", "10.10.40.0/24", "main", "", "", "Payments", ""),
        ("Mumbai data centre", "payments-db", "10.10.41.0/24", "main", "", "", "Payments", "Card database"),
        ("Mumbai data centre", "infrastructure", "10.10.30.0/24", "main", "", "", "Shared services", ""),
        ("Mumbai data centre", "monitoring", "10.10.70.0/24", "main", "", "", "Monitoring", ""),
        ("Mumbai data centre", "backup", "10.10.80.0/24", "main", "", "", "Backup", ""),
        ("Mumbai data centre", "dmz-web", "10.10.60.0/24", "dmz", "", "", "Web Shop", ""),
        ("Pune data centre", "payments-app-dr", "10.20.40.0/24", "main", "", "", "ERP", ""),
        ("Pune data centre", "backup-dr", "10.20.80.0/24", "main", "", "", "Backup", ""),
        ("Branch WAN", "branches", "10.60.0.0/16", "main", "", "", "Branch Sales", ""),
        ("Branch WAN", "wan-edge", "10.255.6.0/30", "main", "", "", "", ""),
        ("uat-databases", "uat-db", "10.31.30.0/24", "main", "", "", "", "UAT customer data"),
        ("vnet-hub", "snet-firewall", "10.100.0.0/24", "rt-hub", "", "", "", ""),
        ("vnet-datalake", "snet-sql", "10.100.8.0/24", "rt-sql", "nsg-sql", "", "Data Lake", ""),
        ("vnet-datalake", "snet-notebooks", "10.100.9.0/24", "rt-notebooks", "nsg-notebooks", "", "Data Lake", ""),
        *(("vpc-mobile", f"sn-app-{c}", f"10.120.{i}.0/24", "rt-app", "sg-mobile", "", "Mobile Backend", "")
          for i, c in enumerate("abcde")),
        ("vpc-mobile", "sn-firewall", "10.120.15.0/28", "rt-firewall", "", "", "", ""),
        ("vpc-mobile-uat", "sn-app-uat", "10.121.4.0/24", "rt-uat", "sg-uat", "", "Mobile Backend", ""),
        ("vpc-testing", "sn-test-a", "10.167.8.0/23", "rt-testing", "sg-testing", "", "Web Testing", ""),
        ("vpc-testing", "sn-test-b", "10.167.50.0/23", "rt-testing", "sg-testing", "", "Web Testing", ""),
    ],
    "Routes": [
        ("Network", "Route table", "Prefix", "Next hop type", "Next hop"),
        ("Mumbai data centre", "main", "0.0.0.0/0", "Firewall", MUM),
        ("Mumbai data centre", "dmz", "0.0.0.0/0", "Firewall", DMZ),
        ("Pune data centre", "main", "0.0.0.0/0", "Firewall", "PUN-DC2-FW01"),
        ("Branch WAN", "main", "0.0.0.0/0", "Firewall", "10.255.6.1"),
        ("uat-databases", "main", "10.121.0.0/16", "Network", "vpc-mobile-uat#rt-uat"),
        ("vnet-hub", "rt-hub", "10.100.8.0/22", "Network", "vnet-datalake"),
        ("vnet-datalake", "rt-sql", "0.0.0.0/0", "Firewall", "10.100.0.4"),
        ("vnet-datalake", "rt-notebooks", "0.0.0.0/0", "Firewall", "10.100.0.5"),
        ("vpc-mobile", "rt-app", "0.0.0.0/0", "Firewall", "10.120.15.4"),
        ("vpc-mobile", "rt-firewall", "10.167.0.0/16", "Network", "tgw-mumbai"),
        ("vpc-mobile-uat", "rt-uat", "10.31.30.0/24", "Network", "uat-databases"),
        ("vpc-testing", "rt-testing", "0.0.0.0/0", "Network", "tgw-mumbai"),
        ("tgw-mumbai", "main", "10.167.0.0/16", "Network", "vpc-testing"),
        ("tgw-mumbai", "main", "0.0.0.0/0", "Firewall", "10.120.15.4"),
    ],
    "Security rules": [
        ("Network", "Security group", "Direction", "Priority", "Action", "Source", "Destination", "Service", "Name"),
        ("vnet-datalake", "nsg-sql", "In", 100, "Allow", "10.20.40.0/24", "10.100.8.0/24", "TCP/1433, TCP/11000-11999", "erp-load"),
        ("vnet-datalake", "nsg-sql", "In", 4096, "Deny", "Any", "Any", "Any", "deny-all"),
        ("vnet-datalake", "nsg-sql", "Out", 65000, "Allow", "Any", "Any", "Any", "default-out"),
        ("vnet-datalake", "nsg-notebooks", "In", 100, "Allow", "10.60.0.0/16", "Any", "TCP/443", "portal"),
        ("vnet-datalake", "nsg-notebooks", "In", 4096, "Deny", "Any", "Any", "Any", "deny-all"),
        ("vnet-datalake", "nsg-notebooks", "Out", 65000, "Allow", "Any", "Any", "Any", "default-out"),
        ("vpc-mobile", "sg-mobile", "Out", "", "Allow", "Any", "Any", "Any", ""),
        ("vpc-mobile", "sg-mobile", "In", "", "Allow", "sg-mobile", "Any", "TCP/443", ""),
        ("vpc-mobile-uat", "sg-uat", "Out", "", "Allow", "Any", "10.31.30.0/24", "TCP/5432", ""),
        ("vpc-testing", "sg-testing", "Out", "", "Allow", "Any", "Internet", "TCP/443", ""),
    ],
}  # fmt: skip


def write(path: Path) -> None:
    book = openpyxl.Workbook()
    book.remove(book.active)
    for title, rows in SHEETS.items():
        sheet = book.create_sheet(title)
        for row in rows:
            sheet.append(row)
    path.parent.mkdir(parents=True, exist_ok=True)
    book.save(path)


if __name__ == "__main__":
    write(TARGET)
