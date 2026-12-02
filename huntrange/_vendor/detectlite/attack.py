"""MITRE ATT&CK (Enterprise) reference data and Sigma tag parsing.

Only a small, hand-checked subset of techniques is embedded (the ones the
bundled rules use plus common Linux/web techniques).  Unknown but
well-formed technique IDs are still accepted; their tactic then comes from
the rule's own tactic tags.  ATT&CK is a trademark of The MITRE Corporation;
this module only references public technique identifiers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

__all__ = [
    "TACTICS",
    "TACTIC_ORDER",
    "TECHNIQUES",
    "AttackMapping",
    "parse_tags",
    "technique_name",
    "tag_problem",
]

# Sigma tactic tag (underscore form) -> (ATT&CK ID, display name), in matrix order.
TACTICS: Dict[str, Tuple[str, str]] = {
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "resource_development": ("TA0042", "Resource Development"),
    "initial_access": ("TA0001", "Initial Access"),
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege_escalation": ("TA0004", "Privilege Escalation"),
    "defense_evasion": ("TA0005", "Defense Evasion"),
    "credential_access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral_movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "command_and_control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}
TACTIC_ORDER: List[str] = list(TACTICS)

_P, _PE, _DE, _CA, _EX, _IA = (
    "persistence", "privilege_escalation", "defense_evasion", "credential_access", "execution", "initial_access")

# Technique ID -> (name, tactics).  Sub-technique names include the parent.
TECHNIQUES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "T1003": ("OS Credential Dumping", (_CA,)),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", (_CA,)),
    "T1021": ("Remote Services", ("lateral_movement",)),
    "T1021.004": ("Remote Services: SSH", ("lateral_movement",)),
    "T1027": ("Obfuscated Files or Information", (_DE,)),
    "T1046": ("Network Service Discovery", ("discovery",)),
    "T1053": ("Scheduled Task/Job", (_EX, _P, _PE)),
    "T1053.003": ("Scheduled Task/Job: Cron", (_EX, _P, _PE)),
    "T1059": ("Command and Scripting Interpreter", (_EX,)),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", (_EX,)),
    "T1070": ("Indicator Removal", (_DE,)),
    "T1070.002": ("Indicator Removal: Clear Linux or Mac System Logs", (_DE,)),
    "T1070.003": ("Indicator Removal: Clear Command History", (_DE,)),
    "T1078": ("Valid Accounts", (_DE, _P, _PE, _IA)),
    "T1078.003": ("Valid Accounts: Local Accounts", (_DE, _P, _PE, _IA)),
    "T1083": ("File and Directory Discovery", ("discovery",)),
    "T1087": ("Account Discovery", ("discovery",)),
    "T1087.001": ("Account Discovery: Local Account", ("discovery",)),
    "T1095": ("Non-Application Layer Protocol", ("command_and_control",)),
    "T1098": ("Account Manipulation", (_P, _PE)),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", (_P, _PE)),
    "T1105": ("Ingress Tool Transfer", ("command_and_control",)),
    "T1110": ("Brute Force", (_CA,)),
    "T1110.001": ("Brute Force: Password Guessing", (_CA,)),
    "T1110.003": ("Brute Force: Password Spraying", (_CA,)),
    "T1110.004": ("Brute Force: Credential Stuffing", (_CA,)),
    "T1136": ("Create Account", (_P,)),
    "T1136.001": ("Create Account: Local Account", (_P,)),
    "T1140": ("Deobfuscate/Decode Files or Information", (_DE,)),
    "T1189": ("Drive-by Compromise", (_IA,)),
    "T1190": ("Exploit Public-Facing Application", (_IA,)),
    "T1222": ("File and Directory Permissions Modification", (_DE,)),
    "T1222.002": ("File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification", (_DE,)),
    "T1505": ("Server Software Component", (_P,)),
    "T1505.003": ("Server Software Component: Web Shell", (_P,)),
    "T1543": ("Create or Modify System Process", (_P, _PE)),
    "T1543.002": ("Create or Modify System Process: Systemd Service", (_P, _PE)),
    "T1546": ("Event Triggered Execution", (_PE, _P)),
    "T1546.004": ("Event Triggered Execution: Unix Shell Configuration Modification", (_PE, _P)),
    "T1547": ("Boot or Logon Autostart Execution", (_P, _PE)),
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules and Extensions", (_P, _PE)),
    "T1548": ("Abuse Elevation Control Mechanism", (_PE, _DE)),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", (_PE, _DE)),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", (_PE, _DE)),
    "T1552": ("Unsecured Credentials", (_CA,)),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", (_CA,)),
    "T1552.004": ("Unsecured Credentials: Private Keys", (_CA,)),
    "T1562": ("Impair Defenses", (_DE,)),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", (_DE,)),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", (_DE,)),
    "T1595": ("Active Scanning", ("reconnaissance",)),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", ("reconnaissance",)),
    "T1595.003": ("Active Scanning: Wordlist Scanning", ("reconnaissance",)),
}

_TECH_TAG_RE = re.compile(r"attack\.t(\d{4})(?:\.(\d{3}))?\Z", re.IGNORECASE)
_GROUP_TAG_RE = re.compile(r"attack\.[gs]\d{4}\Z", re.IGNORECASE)
_KNOWN_NAMESPACES = {"attack", "car", "cve", "d3fend", "detection", "stp", "tlp"}
_TAG_SHAPE_RE = re.compile(r"[a-z0-9_-]+\.[a-z0-9_.-]+\Z", re.IGNORECASE)
_TLP_VALUES = {"clear", "white", "green", "amber", "amber_strict", "red"}


@dataclass
class AttackMapping:
    """ATT&CK information extracted from a rule's tags."""

    techniques: List[str] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)

    def tactic_names(self) -> List[str]:
        return [TACTICS[t][1] for t in self.tactics if t in TACTICS]


def technique_name(tid: str) -> Optional[str]:
    """Return the embedded name of technique ``tid`` (e.g. ``T1110.001``)."""
    entry = TECHNIQUES.get(tid.upper())
    return entry[0] if entry else None


def parse_tags(tags: List[str]) -> AttackMapping:
    """Extract technique IDs and tactics from Sigma ``attack.*`` tags.

    Explicit tactic tags are kept; tactics implied by the embedded technique
    table are added.  Output order follows the ATT&CK matrix and is stable.
    """
    techniques: List[str] = []
    tactics = set()
    for raw in tags:
        if not isinstance(raw, str):
            continue
        tag = raw.strip().lower()
        m = _TECH_TAG_RE.match(tag)
        if m:
            tid = "T" + m.group(1) + ("." + m.group(2) if m.group(2) else "")
            if tid not in techniques:
                techniques.append(tid)
            entry = TECHNIQUES.get(tid) or TECHNIQUES.get("T" + m.group(1))
            if entry:
                tactics.update(entry[1])
            continue
        if tag.startswith("attack."):
            name = tag[len("attack."):].replace("-", "_")
            if name in TACTICS:
                tactics.add(name)
    techniques.sort()
    ordered = [t for t in TACTIC_ORDER if t in tactics]
    return AttackMapping(techniques=techniques, tactics=ordered)


def tag_problem(tag: object) -> Optional[str]:
    """Return a description of what is wrong with ``tag``, or ``None``."""
    if not isinstance(tag, str) or not tag.strip():
        return "tag must be a non-empty string"
    t = tag.strip()
    if t != t.lower():
        return "tags should be lowercase"
    if not _TAG_SHAPE_RE.match(t):
        return "tag must look like 'namespace.value'"
    ns, _, rest = t.partition(".")
    if ns not in _KNOWN_NAMESPACES:
        return f"unknown tag namespace '{ns}'"
    if ns == "attack":
        if _TECH_TAG_RE.match(t) or _GROUP_TAG_RE.match(t):
            return None
        if rest.startswith("t") and rest[1:2].isdigit():
            return "malformed technique id (expected attack.tNNNN or attack.tNNNN.NNN)"
        if rest.replace("-", "_") in TACTICS:
            if "-" in rest:
                return "tactic tags use underscores, e.g. attack.credential_access"
            return None
        return f"unknown ATT&CK tactic or id '{rest}'"
    if ns == "cve" and not re.match(r"\d{4}-\d{4,}\Z", rest):
        return "cve tags look like cve.2021-44228"
    if ns == "tlp" and rest not in _TLP_VALUES:
        return "unknown TLP value"
    return None
