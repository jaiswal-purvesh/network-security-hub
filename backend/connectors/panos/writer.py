"""The only code that can change a Panorama. Loaded by the executor process and by nothing else.

It knows a fixed list of commands and two kinds of place: security rules and service objects of one device group.
Nothing is ever sent twice: after a lost connection nobody knows whether Panorama acted, so the caller has to look.

The commands follow Palo Alto's API documentation. Two things it does not describe are marked "unconfirmed" and
have to be checked on a real Panorama first. Until then every unclear answer counts as a failure.
"""

import re
from collections.abc import Sequence
from xml.etree.ElementTree import Element
from xml.sax.saxutils import escape

from connectors.contracts import ConnectorError, DeviceResult, JobState, Operation, SystemInfo, UnexpectedAnswer
from connectors.panos.client import NotThere, PanosClient
from connectors.panos.connector import DEVICE, PanoramaConnector, quoted

_NAME = r"[A-Za-z0-9_.][A-Za-z0-9 ._-]{0,62}"
_PLACE = re.compile(
    re.escape(DEVICE) + rf"/device-group/entry\[@name='{_NAME}'\]/"
    rf"(?:(?:pre|post)-rulebase/security/rules/entry\[@name='{_NAME}'\](?:/[a-z-]+)?|service/entry\[@name='{_NAME}'\])"
)
_LOCKS = ("config-lock", "commit-lock")


class PanoramaWriter:
    def __init__(self, client: PanosClient, admin: str):
        if not re.fullmatch(r"[A-Za-z0-9_.@\\-]{1,63}", admin):
            raise ConnectorError("The name of the Panorama account for changes is missing or not valid.")
        self._client = client
        self._admin = admin
        self._reader = PanoramaConnector(client)

    def check(self) -> SystemInfo:
        return self._reader.check()

    # -- before

    def pending_changes(self) -> list[str]:
        """Uncommitted work on Panorama, by anyone. An answer that is not clearly empty counts as pending."""
        answer = self._once({"type": "op", "cmd": "<show><config><list><change-summary/></list></config></show>"})
        result = answer.find("result")
        found = [t.strip() for t in (result if result is not None else answer).itertext() if t.strip()]
        named = [e.get("name") or "" for e in answer.iter() if e.get("name")]
        return sorted({*found, *named})[:20]

    def lock(self, comment: str) -> None:
        for kind in _LOCKS:  # unconfirmed: the documentation shows how to remove a lock, not how to add one
            self._op(f"<request><{kind}><add><comment>{escape(comment)}</comment></add></{kind}></request>")

    def unlock(self) -> None:
        """Safe to call when a lock was never taken."""
        problems = []
        for kind in reversed(_LOCKS):
            try:
                self._op(f"<request><{kind}><remove></remove></{kind}></request>")
            except UnexpectedAnswer as exc:
                if "not currently locked" not in str(exc).lower():
                    problems.append(str(exc))
        if problems:
            raise UnexpectedAnswer(" ".join(problems))

    # -- the change

    def apply(self, op: Operation) -> None:
        if not _PLACE.fullmatch(op.xpath):
            raise ValueError("The executor may only touch security rules and services of a device group")
        data = {"type": "config", "action": op.action, "xpath": op.xpath}
        if op.action in ("set", "edit"):
            data["element"] = op.element
        elif op.action == "move":
            data["where"] = op.where
            if op.dst:
                data["dst"] = quoted(op.dst)
        self._once(data)

    def candidate(self, xpath: str) -> Element | None:
        """What Panorama holds now, before the commit."""
        if not _PLACE.fullmatch(xpath):
            raise ValueError("Not a place of a change")
        try:
            answer = self._once({"type": "config", "action": "get", "xpath": xpath})
        except NotThere:
            return None
        result = answer.find("result")
        return next(iter(result), None) if result is not None else None

    def revert(self, device_group: str) -> None:
        """Throw away what this account has not committed, in one device group. Nobody else's work is touched."""
        self._op(
            f"<revert><config><partial><admin><member>{escape(self._admin)}</member></admin>"
            f"<device-group><member>{escape(quoted(device_group))}</member></device-group>"
            "<no-template/><no-template-stack/><no-log-collector-group/><no-log-collector/>"
            "<device-and-network>excluded</device-and-network></partial></config></revert>"
        )

    # -- jobs

    def validate(self) -> str:
        return self._job(self._op("<validate><full></full></validate>"))

    def commit(self, description: str) -> str:
        """Only what this account changed."""
        cmd = (
            f"<commit><description>{escape(description)}</description><partial>"
            f"<admin><member>{escape(self._admin)}</member></admin></partial></commit>"
        )
        return self._job(self._once({"type": "commit", "action": "partial", "cmd": cmd}))

    def push(self, device_group: str, description: str) -> str:
        cmd = (
            f'<commit-all><shared-policy><device-group><entry name="{escape(quoted(device_group))}"/></device-group>'
            f"<include-template>no</include-template><description>{escape(description)}</description>"
            "</shared-policy></commit-all>"
        )
        return self._job(self._once({"type": "commit", "action": "all", "cmd": cmd}))

    def job(self, job_id: str) -> JobState:
        if not job_id.isdigit():
            raise ValueError("Not a job number")
        # Reading may be repeated.
        node = self._client.show(f"<show><jobs><id>{job_id}</id></jobs></show>").find("job")
        if node is None:
            raise UnexpectedAnswer(f"Panorama does not know job {job_id}.")
        lines = [t.strip() for part in ("details", "warnings") for e in node.findall(part) for t in e.itertext()]
        return JobState(
            job_id=job_id,
            finished=(node.findtext("status") or "").strip() == "FIN",
            # Anything but a plain OK is not a success.
            succeeded=(node.findtext("result") or "").strip() == "OK",
            progress=(node.findtext("progress") or "").strip(),
            messages=tuple(t[:500] for t in lines if t)[:30],
            devices=tuple(_device(d) for d in node.iterfind("devices/entry")),  # unconfirmed layout
        )

    # -- internals

    def _once(self, data: dict[str, str]) -> Element:
        return self._client.change(data)

    def _op(self, cmd: str) -> Element:
        return self._once({"type": "op", "cmd": cmd})

    @staticmethod
    def _job(answer: Element) -> str:
        job = (answer.findtext("result/job") or "").strip()
        if not job.isdigit():
            said = " ".join(t.strip() for t in answer.itertext() if t.strip())[:200]
            raise UnexpectedAnswer(f"Panorama started no job: {said or 'no reason given'}")
        return job


def _device(node: Element) -> DeviceResult:
    said: Sequence[str] = [t.strip() for t in (*node.itertext(),) if t.strip()]
    return DeviceResult(
        serial=(node.findtext("serial-no") or node.get("name") or "").strip(),
        succeeded=(node.findtext("result") or "").strip() == "OK",
        message=" ".join(said)[:500],
    )
