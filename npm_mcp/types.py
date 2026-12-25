"""Shared typing aliases (issue #7 split): Literal parameter unions used by
tool signatures (SDK schema generation) and the guard decorators.
"""
from __future__ import annotations

from typing import Literal, ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")
ForwardScheme = Literal["http", "https"]
ForwardSchemeAuto = Literal["auto", "http", "https"]
CertificateProvider = Literal["letsencrypt", "other"]
KeyType = Literal["rsa", "ecdsa"]
CertificateRef = int | Literal["new"]
SettingValue = Literal["congratulations", "404", "444", "redirect", "html"]
# Issue #9: per-endpoint expand relations audited against the upstream NPM
# backend (models allowGraph + routes) and verified live on NPM 2.17.1.
HostExpand = Literal["owner", "certificate"]
ProxyHostExpand = Literal["owner", "access_list", "certificate"]
CertificateExpand = Literal["owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"]
AccessListExpand = Literal["owner", "items", "clients"]
AccessListGetExpand = Literal["owner", "items", "clients", "proxy_hosts"]
UserExpand = Literal["permissions"]
AuditLogExpand = Literal["user"]
