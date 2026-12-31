"""What the simulated Panorama holds: the active configuration, the candidate, locks, jobs and what each device
group last received. Enough to try a change from the first step to the last, including the ways it can go wrong."""

import copy
import re
import time
from xml.etree.ElementTree import SubElement, tostring
from xml.sax.saxutils import escape

import policy_data
from defusedxml.ElementTree import fromstring

DEVICE = "/config/devices/entry[@name='localhost.localdomain']"
ADMIN = "hub-changes"
_PATH = re.compile(re.escape(DEVICE) + r"/device-group/entry\[@name='([^']+)'\](?:/(.+))?")
_STEP = re.compile(r"([\w-]+)(?:\[@name='([^']+)'\])?")
JOB_SECONDS = 0.0  # set for a demonstration, so the progress can be seen


class Store:
    def __init__(self, groups):
        self.groups = groups
        self.reset()

    def reset(self) -> None:
        parts = [p for p in policy_data.PARTS if p != "rulebase"]
        self.active = {
            g: fromstring(f"<entry name='{g}'>{''.join(policy_data.section(g, p) for p in parts)}</entry>")
            for g in self.groups
        }
        self.candidate = copy.deepcopy(self.active)
        self.pushed: dict[str, dict[str, set[str]]] = {}  # serial -> device group -> names of its security rules
        self.locks: dict[str, str] = {}
        self.jobs: dict[int, dict] = {}
        self.dirty: set[str] = set()  # who has uncommitted changes
        self.stale: set[str] = set()  # serial numbers that do not have the newest policy
        self.log: list[str] = []

    # -- reading

    def section(self, group: str) -> str:
        return "".join(tostring(c, encoding="unicode") for c in self.active[group])

    def rules(self, group: str, base: str, kind: str) -> list[str]:
        return [e.get("name") for e in self.active[group].iterfind(f"{base}/{kind}/rules/entry")]

    def get(self, xpath: str) -> str | None:
        child = self._find(xpath)[2]
        return tostring(child, encoding="unicode") if child is not None else None

    # -- the candidate

    def _find(self, xpath: str, make: bool = False):
        match = _PATH.fullmatch(xpath)
        if not match or match[1] not in self.candidate or not match[2]:
            raise ValueError("No such node")
        node, parent = self.candidate[match[1]], None
        steps = match[2].split("/")
        for text in steps:
            tag, name = _STEP.fullmatch(text).groups()
            parent = node
            node = next(
                (c for c in parent if c.tag == tag and (name is None or c.get("name") == name)),
                None,
            )
            if node is None:
                if not make:
                    return parent, text, None
                node = SubElement(parent, tag, {"name": name} if name else {})
        return parent, steps[-1], node

    def change(self, action: str, xpath: str, element: str, where: str, dst: str) -> str | None:
        """None, or the error Panorama would give."""
        self.log.append(f"{action} {xpath.split('/device-group/')[-1]}")
        parent, _, node = self._find(xpath, make=action == "set")
        if action == "set":
            for new in fromstring(f"<x>{element}</x>"):
                old = node.find(new.tag)
                if old is None:
                    node.append(new)
                elif new.tag in (
                    "from",
                    "to",
                    "source",
                    "destination",
                    "application",
                    "service",
                ):
                    known = {m.text for m in old}  # set adds members, it does not replace them
                    old.extend(m for m in new if m.text not in known)
                else:
                    node[list(node).index(old)] = new
        elif action == "edit":
            new = fromstring(element)
            if node is None:
                parent.append(new)
            else:
                parent[list(parent).index(node)] = new
        elif node is None:
            return "No such node"
        elif action == "delete":
            parent.remove(node)
        elif action == "move":
            parent.remove(node)
            names = [e.get("name") for e in parent]
            if where in ("before", "after"):
                if dst not in names:
                    parent.append(node)
                    return f"{dst} does not exist"
                parent.insert(names.index(dst) + (where == "after"), node)
            else:
                parent.insert(0 if where == "top" else len(names), node)
        self.dirty.add(ADMIN)
        return None

    def revert(self) -> None:
        self.candidate = copy.deepcopy(self.active)
        self.dirty.discard(ADMIN)

    # -- jobs

    def job(
        self,
        kind: str,
        ok: bool,
        messages: list[str],
        devices: list[tuple[str, bool, str]] = (),
    ) -> int:
        number = max(self.jobs, default=100) + 1
        self.jobs[number] = {
            "kind": kind,
            "ok": ok,
            "messages": messages,
            "devices": list(devices),
            "at": time.time(),
        }
        return number

    def job_xml(self, number: int) -> str:
        j = self.jobs[number]
        gone = time.time() - j["at"]
        if gone < JOB_SECONDS:
            share = int(gone / JOB_SECONDS * 100)
            state = f"<status>ACT</status><result>PEND</result><progress>{share}</progress>"
            return f"<job><id>{number}</id><type>{j['kind']}</type>{state}</job>"
        lines = "".join(f"<line>{escape(m)}</line>" for m in j["messages"])
        devices = "".join(
            f'<entry name="{s}"><serial-no>{s}</serial-no><result>{"OK" if ok else "FAIL"}</result>'
            f"<status>{escape(text)}</status></entry>"
            for s, ok, text in j["devices"]
        )
        return (
            f"<job><id>{number}</id><type>{j['kind']}</type><status>FIN</status>"
            f"<result>{'OK' if j['ok'] else 'FAIL'}</result>"
            f"<progress>100</progress><details>{lines}</details><warnings/>"
            + (f"<devices>{devices}</devices>" if devices else "")
            + "</job>"
        )

    def commit(self, fault: str) -> int:
        if fault == "commit":
            return self.job(
                "Commit",
                False,
                ["Validation Error: rule -> service is not a valid reference"],
            )
        if fault != "drift":  # drift: the job says OK, and the configuration did not change
            self.active = copy.deepcopy(self.candidate)
        else:
            self.candidate = copy.deepcopy(self.active)
        self.dirty.discard(ADMIN)
        return self.job("Commit", True, ["Configuration committed successfully"])

    def push(self, group: str, firewalls: dict[str, bool], fault: str) -> int:
        """firewalls: serial number -> connected."""
        devices = []
        for n, (serial, connected) in enumerate(firewalls.items()):
            if not connected:
                devices.append((serial, False, "device not connected"))
            elif fault == "push" and n == 0:
                devices.append((serial, False, "commit failed on the device"))
            else:
                devices.append((serial, True, "commit succeeded"))
                self.stale.discard(serial)
                continue
            self.stale.add(serial)
        good = all(ok for _, ok, _ in devices)
        return self.job(
            "CommitAll",
            good,
            ["Push finished" if good else "Push failed on some devices"],
            devices,
        )
