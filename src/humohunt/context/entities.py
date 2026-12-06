"""Vendor-neutral entity scopes for historical context."""

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal

from humohunt.data.identity import identify

Kind = Literal["tenant", "asset", "boot", "account", "process", "destination"]
_MAX_ADDRESS = 45
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")


@dataclass(frozen=True)
class Authority:
    """Verified, opaque routing scope established outside the incoming evidence."""

    tenant: str
    asset: str | None = None
    boot: str | None = None
    account_authority: str | None = None


@dataclass(frozen=True)
class Entity:
    kind: Kind
    tenant: str
    key: tuple[str, ...]
    quality: Literal["established_scope", "scoped_observation"]


def resolve(  # noqa: PLR0911 - explicit entity kinds
    authority: Authority,
    kind: Kind,
    identifier: str | None = None,
    *,
    port: int | None = None,
    protocol: str | None = None,
) -> Entity | None:
    """Neither a hostname, username, IP nor PID alone can establish identity."""
    labels = (authority.tenant, authority.asset, authority.boot, authority.account_authority)
    if any(label is not None and not _LABEL.fullmatch(label) for label in labels):
        return None
    if kind == "tenant":
        return Entity(kind, authority.tenant, (), "established_scope")
    if kind == "account":
        account = identify("user", identifier, scope=authority.account_authority)
        if account.key is not None:
            return Entity(kind, authority.tenant, account.key[1:], "scoped_observation")
        return None
    if authority.asset is None:
        return None
    if kind == "asset":
        return Entity(kind, authority.tenant, (authority.asset,), "established_scope")
    if kind == "boot" and authority.boot is not None:
        return Entity(
            kind, authority.tenant, (authority.asset, authority.boot), "established_scope"
        )
    if kind == "process" and authority.boot is not None:
        process = identify("process", identifier, scope=authority.asset)
        if process.key is not None:
            return Entity(
                kind,
                authority.tenant,
                (authority.asset, authority.boot, process.key[-1]),
                "scoped_observation",
            )
    if (
        kind == "destination"
        and protocol in ("tcp", "udp")
        and type(port) is int
        and 0 <= port <= 65535  # noqa: PLR2004 - bounded transport port
        and identifier is not None
        and len(identifier) <= _MAX_ADDRESS
        and "%" not in identifier
    ):
        try:
            address = str(ipaddress.ip_address(identifier))
        except ValueError:
            return None
        return Entity(
            kind,
            authority.tenant,
            (authority.asset, protocol, address, str(port)),
            "scoped_observation",
        )
    return None
