"""Tells you what a bash command will do before you run it."""
import json
from dataclasses import dataclass
from typing import Optional, Union

from ._shellproof import check_json

__all__ = ["check", "Report", "Effect", "Unknown"]


@dataclass(frozen=True)
class Unknown:
    """Text whose value is only known when the command runs, such as ``$FILE``."""

    raw: str
    many: bool
    """True if it can become any number of words, False if it is exactly one."""


Arg = Union[str, Unknown]


@dataclass(frozen=True)
class Effect:
    kind: str
    """read, write, delete, network, runs_code, privilege, process or unknown."""
    program: str
    targets: "tuple[Arg, ...]"


@dataclass(frozen=True)
class Report:
    verdict: str
    """read_only, has_effects or ask."""
    reason: Optional[str]
    """Why the verdict is ask."""
    effects: "tuple[Effect, ...]"
    commands: "tuple[tuple[Arg, ...], ...]"
    """Every program that can start. Only complete when the verdict isn't ask."""

    @property
    def read_only(self) -> bool:
        return self.verdict == "read_only"


def _arg(a) -> Arg:
    if isinstance(a, str):
        return a
    many = "many" in a
    return Unknown(a["many" if many else "one"], many)


def check(command: str) -> Report:
    r = json.loads(check_json(command))
    return Report(
        r["verdict"],
        r["reason"],
        tuple(Effect(e["kind"], e["program"], tuple(map(_arg, e["targets"]))) for e in r["effects"]),
        tuple(tuple(map(_arg, c)) for c in r["commands"]),
    )
