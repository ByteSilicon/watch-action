#!/usr/bin/env python3
"""Send a build's SBOMs to ByteSilicon Watch from CI, record the release, and gate it on the result.

Standard library only (Python 3.9+). The token comes from $BSWATCH_TOKEN, never from the command line.
Download it from your Watch instance: curl -fsSL "$BSWATCH_URL/ci/bswatch-upload.py" -o bswatch-upload.py

  # Product Security Hub: creates or updates the release with its build identity, waits for the
  # assessment and gates on the three-way verdicts (applies / needs review / does not apply)
  bswatch-upload.py --hub --product GW-100 --version 2.4.1 tmp/deploy/
  # Watch only: a version of a Watch product
  bswatch-upload.py --product 3 --version 1.4.0 --fail-on P0,P1 --fail-on-kev tmp/deploy/

On GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines and CircleCI the version (a
tag), commit, repository address and pipeline address are read from the CI's own variables; options
override them.

What leaves this machine: never a file as it is. Each file is recognised by its content, and a new one is written
with only the fields Watch reads (names, versions, identifiers, licences, checksums and suppliers of components, what
depends on what, the build's own CVE decisions, which kernel options are on, and the kernel's compiled files). People,
email addresses, URLs, paths, comments and unknown fields stay here. "--preview DIR" writes exactly what would be sent
to a folder, sends nothing and needs no token.

Exit codes: 0 gate passed, 1 gate failed, 2 usage, upload or server error.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

CLIENT = "bswatch-upload/0.3"
SKIP_DIRS = ("/by-spdxid-hash/", "/by-hash/")
CONFIG_NAME = re.compile(r"^(?:\.config|config|kernel[._-]?config|config-[\w.+-]+|[\w.+-]+\.config)(?:\.gz)?$")
RETRY_STATUS = (429, 502, 503, 504)


def is_status_name(base: str) -> bool:
    return base.endswith((".bb", ".bbappend", ".inc", ".conf")) or (
        base.endswith((".txt", ".env")) and ("cve" in base or "bitbake" in base)
    )


def wanted(path: str) -> bool:
    """By name only, to skip images and logs without reading them. What is sent is decided by the content."""
    lower = path.lower()
    base = lower.rsplit("/", 1)[-1]
    if any(d in "/" + lower for d in SKIP_DIRS):
        return False
    if base.startswith("."):
        return base in (".config", ".config.gz")
    return (
        lower.endswith((".json", ".jsonld", ".compiled-sources.txt"))
        or "debugsources.json" in base
        or bool(CONFIG_NAME.match(base))
        or is_status_name(base)
    )


# What is sent
#
# Nothing is sent as it is. Each file is recognised by its content, and a new one is written from the fields Watch
# reads. A field that is not named here stays on this machine, also when a tool adds it next year.

MAX_FILE = 64 * 1024 * 1024
MAX_FILES = 20_000
SOURCE_NAME = re.compile(r"^[\w@+,.~/-]+\.(?:c|h|s|cc|cpp|cxx|hpp|rs|dts|dtsi|lds|asn1)$", re.I)
KERNEL_OR_BOOT = re.compile(r"^(?:linux(?!-libc|-firmware|-api)|kernel|u-boot|trusted-firmware|tf-a|optee-os|op-tee|grub|barebox)", re.I)
KEEP_QUALIFIERS = ("arch", "distro", "epoch")
YOCTO_PROPERTY = re.compile(r"yocto|^oe:|^bitbake|^openembedded", re.I)
PLAIN_REF = re.compile(r"^[\w.:+@~-]{1,200}$")
SPDX_REF = re.compile(r"^(?:https?://spdx(?:docs)?\.org/|_:|urn:)[\w.:+@~/%#-]+$")
OE = "https://rdf.openembedded.org/spdx/3.0/"
STATUS_LINE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?(?:CVE_STATUS(?::pn-[\w.+-]+)?\[CVE-\d{4}-\d{4,}\]|CVE_CHECK_(?:IGNORE|WHITELIST)(?::pn-[\w.+-]+)?)"
    r"[ \t]*[:?+.]?=[ \t]*(?:\"[^\"]*\"|'[^']*')", re.M | re.I)
STATUS_GROUPS = re.compile(r"^[ \t]*CVE_STATUS_GROUPS(?::pn-[\w.+-]+)?[ \t]*[:?+.]?=[ \t]*[\"'](?P<value>[^\"']*)[\"']", re.M)
RECIPE_NAME = re.compile(r'^PN="[\w.+-]+"', re.M)
SECRETS = {
    "a private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "an AWS key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "a GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    "a GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "a Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "a Watch token": re.compile(r"\bbsw_[A-Za-z0-9_-]{20,}"),
    "a signed web token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."),
}


class Refused(Exception):
    """A file that must not be sent, with the reason."""


def text_of(value, limit: int = 500) -> str:
    """One line of plain text, without user names, passwords or email addresses."""
    text = " ".join(str(value).split())
    text = re.sub(r"([a-z][a-z0-9+.-]*://)[^/\s@]*@", r"\1", text, flags=re.I)
    return re.sub(r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", "[email removed]", text, flags=re.I)[:limit]


def purl_of(value) -> str:
    """The package URL without its path and without qualifiers such as download_url and vcs_url."""
    text = str(value).strip().split("#", 1)[0]
    base, _, query = text.partition("?")
    kept = [q for q in query.split("&") if q.split("=", 1)[0].lower() in KEEP_QUALIFIERS]
    return base[:500] + ("?" + "&".join(kept) if kept else "")


def ref_of(value) -> str:
    """An identifier inside the SBOM. A plain one is kept; one that could be a path or an address becomes a hash, the
    same one in every file of the build."""
    text = str(value)
    link = re.match(r"^(urn:cdx:[\w-]{1,60}/\d+)#(.*)$", text, re.I)
    if link:
        return f"{link.group(1)}#{ref_of(link.group(2))}"
    if PLAIN_REF.match(text) or (text.startswith("pkg:") and purl_of(text) == text and "@" in text):
        return text
    return "ref-" + hashlib.sha256(text.encode()).hexdigest()[:20]


def _items(value) -> list:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _supplier_name(value) -> str:
    """A company, not a person: "Name <mail>" and "Name (mail)" lose the address."""
    return re.sub(r"\s*[<(][^<>()]*(?:@|\[email removed\])[^<>()]*[>)]", "", text_of(value, 200)).replace("[email removed]", "").strip()


def _properties(raw) -> list[dict]:
    out = []
    for p in _items(raw):
        name = str(p.get("name", ""))
        if name.lower() in ("cpe", "cdx:cpe"):
            out.append({"name": name, "value": text_of(p.get("value", ""))})
        elif name.lower() in ("recipe", "yocto:recipe", "recipe_name", "recipe-name"):
            out.append({"name": name, "value": text_of(p.get("value", ""), 200)})
        elif YOCTO_PROPERTY.search(name) and len(name) < 100:
            out.append({"name": name, "value": ""})  # only says that Yocto made it
    return out


def _cdx_component(raw: dict) -> dict:
    kind = str(raw.get("type", "library"))
    children = _cdx_components(raw.get("components"))
    out = {"type": kind if re.fullmatch(r"[a-z-]{1,40}", kind) else "library", "name": text_of(raw.get("name") or "", 300)}
    if raw.get("version") is not None:
        out["version"] = text_of(raw["version"], 200)
    if isinstance(raw.get("purl"), str):
        out["purl"] = purl_of(raw["purl"])
    if isinstance(raw.get("cpe"), str):
        out["cpe"] = text_of(raw["cpe"])
    if raw.get("bom-ref"):
        out["bom-ref"] = ref_of(raw["bom-ref"])
    hashes = [{"alg": h["alg"], "content": h["content"]} for h in _items(raw.get("hashes"))
              if re.fullmatch(r"[\w./-]{1,30}", str(h.get("alg", ""))) and re.fullmatch(r"[0-9a-fA-F]{16,200}", str(h.get("content", "")))]
    if hashes:
        out["hashes"] = hashes
    licenses = []
    for entry in _items(raw.get("licenses")):
        lic = entry.get("license") if isinstance(entry.get("license"), dict) else {}
        if entry.get("expression"):
            licenses.append({"expression": text_of(entry["expression"])})
        elif lic.get("id") or lic.get("name"):
            key = "id" if lic.get("id") else "name"
            licenses.append({"license": {key: text_of(lic[key], 200)}})
    if licenses:
        out["licenses"] = licenses
    supplier = raw["supplier"].get("name") if isinstance(raw.get("supplier"), dict) else raw.get("publisher")
    if supplier and _supplier_name(supplier):
        out["supplier"] = {"name": _supplier_name(supplier)}
    properties = _properties(raw.get("properties"))
    if properties:
        out["properties"] = properties
    if children:
        out["components"] = children
    return out


def _cdx_components(raw) -> list[dict]:
    out = []
    for c in _items(raw):
        if c.get("type") == "file" and not c.get("purl") and not c.get("cpe"):
            out += _cdx_components(c.get("components"))  # a path on the device: nothing can be matched to it
        else:
            out.append(_cdx_component(c))
    return out


def _cdx_vulnerabilities(raw) -> list[dict]:
    """The build's own statements: fixed, or not affected. Everything else about vulnerabilities Watch knows itself."""
    out = []
    for v in _items(raw):
        analysis = v.get("analysis") if isinstance(v.get("analysis"), dict) else {}
        if analysis.get("state") not in ("resolved", "resolved_with_pedigree", "not_affected", "false_positive"):
            continue
        affects = []
        for a in _items(v.get("affects")):
            if a.get("ref"):
                ref = str(a["ref"])
                affects.append({"ref": ref_of(ref)})
                if ref.startswith("pkg:") and purl_of(ref) != ref_of(ref):
                    affects.append({"ref": purl_of(ref)})  # some tools name the component by its package URL
        kept = {k: text_of(analysis[k], 1000) for k in ("state", "justification", "detail") if analysis.get(k)}
        out.append({"id": text_of(v.get("id", ""), 60), "analysis": kept, "affects": affects})
    return out


def clean_cyclonedx(doc: dict) -> dict:
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    tools = meta.get("tools")
    if isinstance(tools, dict):
        tools = _items(tools.get("components")) + _items(tools.get("services"))
    metadata: dict = {}
    if meta.get("timestamp"):
        metadata["timestamp"] = text_of(meta["timestamp"], 40)
    named = [{k: text_of(t[k], 100) for k in ("vendor", "name", "version") if t.get(k)} for t in _items(tools) if t.get("name")]
    if named:
        metadata["tools"] = named
    root = _cdx_component({k: v for k, v in meta["component"].items() if k != "components"}) if isinstance(meta.get("component"), dict) else None
    if root:
        metadata["component"] = root
    if _properties(meta.get("properties")):
        metadata["properties"] = _properties(meta.get("properties"))
    out = {"bomFormat": "CycloneDX", "specVersion": text_of(doc.get("specVersion", "1.6"), 10), "version": 1, "metadata": metadata}
    if re.fullmatch(r"(?:urn:uuid:)?[0-9a-fA-F-]{36}", str(doc.get("serialNumber", ""))):
        out["serialNumber"] = doc["serialNumber"]
    components = _cdx_components(doc.get("components"))
    if components or "components" in doc:
        out["components"] = components
    dependencies = [{"ref": ref_of(d["ref"]), "dependsOn": [ref_of(r) for r in d.get("dependsOn") or [] if isinstance(r, str)]}
                    for d in _items(doc.get("dependencies")) if d.get("ref")]
    if dependencies:
        out["dependencies"] = dependencies
    vulnerabilities = _cdx_vulnerabilities(doc.get("vulnerabilities"))
    if vulnerabilities:
        out["vulnerabilities"] = vulnerabilities
    return out


def clean_spdx2(doc: dict, sources: bool) -> dict:
    info = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
    creators = [text_of(c, 200) for c in info.get("creators") or [] if isinstance(c, str) and c.startswith("Tool:")]
    out: dict = {"spdxVersion": text_of(doc.get("spdxVersion"), 20), "SPDXID": ref_of(doc.get("SPDXID", "SPDXRef-DOCUMENT")),
                 "name": text_of(doc.get("name") or "", 200), "creationInfo": {"creators": creators}}
    if info.get("created"):
        out["creationInfo"]["created"] = text_of(info["created"], 40)
    packages, known = [], {str(doc.get("SPDXID", "SPDXRef-DOCUMENT"))}
    for raw in _items(doc.get("packages")):
        known.add(str(raw.get("SPDXID")))
        p: dict = {"name": text_of(raw.get("name") or "", 300)}
        if raw.get("SPDXID"):
            p["SPDXID"] = ref_of(raw["SPDXID"])
        for key in ("versionInfo", "licenseConcluded", "licenseDeclared", "primaryPackagePurpose"):
            if raw.get(key) is not None:
                p[key] = text_of(raw[key])
        if str(raw.get("supplier", "")).startswith("Organization:") and _supplier_name(raw["supplier"]):
            p["supplier"] = _supplier_name(raw["supplier"])
        refs = []
        for r in _items(raw.get("externalRefs")):
            kind = str(r.get("referenceType", ""))
            if kind.lower() == "purl":
                refs.append({"referenceType": kind, "referenceLocator": purl_of(r.get("referenceLocator", ""))})
            elif kind.lower() in ("cpe23type", "cpe22type"):
                refs.append({"referenceType": kind, "referenceLocator": text_of(r.get("referenceLocator", ""))})
        sums = [{"algorithm": c["algorithm"], "checksumValue": c["checksumValue"]} for c in _items(raw.get("checksums"))
                if re.fullmatch(r"[\w-]{1,30}", str(c.get("algorithm", ""))) and re.fullmatch(r"[0-9a-fA-F]{16,200}", str(c.get("checksumValue", "")))]
        p.update({k: v for k, v in (("externalRefs", refs), ("checksums", sums)) if v})
        packages.append(p)
    out["packages"] = packages
    described = [ref_of(r) for r in doc.get("documentDescribes") or [] if isinstance(r, str) and r in known]
    if described:
        out["documentDescribes"] = described
    out["relationships"] = [
        {"spdxElementId": ref_of(r["spdxElementId"]), "relationshipType": r["relationshipType"], "relatedSpdxElement": ref_of(r["relatedSpdxElement"])}
        for r in _items(doc.get("relationships"))
        if r.get("relationshipType") in ("DESCRIBES", "DESCRIBED_BY", "DEPENDS_ON", "CONTAINS", "DEPENDENCY_OF", "CONTAINED_BY")
        and str(r.get("spdxElementId")) in known and str(r.get("relatedSpdxElement")) in known]
    if sources:
        out["files"] = [{"fileName": f["fileName"], "fileTypes": ["SOURCE"]} for f in _items(doc.get("files"))
                        if "SOURCE" in (f.get("fileTypes") or []) and SOURCE_NAME.match(str(f.get("fileName", "")))]
    return out


SPDX3_GROUPS = ("SpdxDocument", "software_Sbom", "Bom", "Bundle")
SPDX3_LICENSES = ("simplelicensing_LicenseExpression", "expandedlicensing_License", "expandedlicensing_ListedLicense",
                  "expandedlicensing_CustomLicense")


def _spdx3_id(value) -> str | None:
    """Identifiers are web-style names. Yocto links its documents with them, so those stay as they are."""
    if isinstance(value, dict):
        value = value.get("spdxId", value.get("@id"))
    if not value:
        return None
    text = str(value)
    if SPDX_REF.match(text):
        return text
    return ref_of(text)


def _spdx3_ids(value) -> list[str]:
    return [i for i in (_spdx3_id(v) for v in (value if isinstance(value, list) else [value])) if i]


def _first(raw: dict, *names):
    return next((raw[n] for n in names if raw.get(n) is not None), None)


def clean_spdx3(doc: dict, sources: bool) -> dict:
    graph = _first(doc, "@graph", "elements", "element")
    graph = _items(graph) if isinstance(graph, list) else [doc]
    out = []
    kept: set[str] = set()
    links = []
    for raw in graph:
        kind = raw.get("type", raw.get("@type", ""))
        kind = str((kind[0] if kind else "") if isinstance(kind, list) else kind).rsplit("#", 1)[-1].rstrip("/")
        if "/" in kind:
            parts = kind.split("/")
            kind = f"{parts[-2].lower()}_{parts[-1]}" if parts[-2][:1].isupper() else parts[-1]
        e: dict = {"type": kind}
        id_key = "spdxId" if raw.get("spdxId") else "@id"
        if _spdx3_id(raw):
            e[id_key] = _spdx3_id(raw)
        info = raw.get("creationInfo")
        if isinstance(info, dict):
            e["creationInfo"] = {"type": "CreationInfo", **{k: text_of(info[k], 40) for k in ("specVersion", "created") if info.get(k)},
                                 "createdUsing": _spdx3_ids(info.get("createdUsing") or [])}
        elif info:
            e["creationInfo"] = _spdx3_id(info)
        marks = []
        for ext in _items(raw.get("extension") if isinstance(raw.get("extension"), list) else [raw.get("extension")]):
            mark: dict = {k: ext[k] for k in (OE + "alias", OE + "link-name") if SPDX_REF.match(str(ext.get(k, ""))) or re.fullmatch(r"[0-9a-f]{64}", str(ext.get(k, "")))}
            if ext.get(OE + "is-native"):
                mark[OE + "is-native"] = True
            if mark:
                marks.append(mark)
        if marks:
            e["extension"] = marks
        if kind == "CreationInfo":
            e.update({k: text_of(raw[k], 40) for k in ("specVersion", "created") if raw.get(k)})
            e["createdUsing"] = _spdx3_ids(raw.get("createdUsing") or [])
        elif kind in ("Tool", "Organization"):
            e["name"] = _supplier_name(raw.get("name") or "")
        elif kind in SPDX3_GROUPS:
            e["name"] = text_of(raw.get("name") or "", 200)
            e["rootElement"] = _spdx3_ids(raw.get("rootElement") or [])
        elif kind in SPDX3_LICENSES:
            for k in ("simplelicensing_licenseExpression", "name"):
                if raw.get(k):
                    e[k] = text_of(raw[k])
        elif kind == "software_Package":
            e["name"] = text_of(raw.get("name") or "", 300)
            for new, names in (("software_packageVersion", ("software_packageVersion", "packageVersion")),
                               ("software_primaryPurpose", ("software_primaryPurpose", "primaryPurpose"))):
                if _first(raw, *names) is not None:
                    e[new] = text_of(_first(raw, *names), 200)
            if isinstance(_first(raw, "software_packageUrl", "packageUrl"), str):
                e["software_packageUrl"] = purl_of(_first(raw, "software_packageUrl", "packageUrl"))
            if "FILE_LAYERNAME" in str(_first(raw, "software_sourceInfo", "sourceInfo") or ""):
                e["software_sourceInfo"] = "FILE_LAYERNAME"  # says "this is a recipe"; the rest names build paths
            if raw.get("suppliedBy"):
                e["suppliedBy"] = _spdx3_id(raw["suppliedBy"])
            ids = []
            for i in _items(raw.get("externalIdentifier") if isinstance(raw.get("externalIdentifier"), list) else [raw.get("externalIdentifier")]):
                which = str(_first(i, "externalIdentifierType", "identifierType") or "")
                if which.lower() in ("cpe23", "cpe22"):
                    ids.append({"type": "ExternalIdentifier", "externalIdentifierType": which, "identifier": text_of(i.get("identifier", ""))})
                elif which.lower() in ("packageurl", "purl"):
                    ids.append({"type": "ExternalIdentifier", "externalIdentifierType": which, "identifier": purl_of(i.get("identifier", ""))})
            hashes = [{"type": "Hash", "algorithm": h["algorithm"], "hashValue": h["hashValue"]}
                      for h in _items(raw.get("verifiedUsing") if isinstance(raw.get("verifiedUsing"), list) else [raw.get("verifiedUsing")])
                      if re.fullmatch(r"[\w-]{1,30}", str(h.get("algorithm", ""))) and re.fullmatch(r"[0-9a-fA-F]{16,200}", str(h.get("hashValue", "")))]
            e.update({k: v for k, v in (("externalIdentifier", ids), ("verifiedUsing", hashes)) if v})
        elif kind == "software_File":
            if not sources or raw.get("software_primaryPurpose") != "source" or not SOURCE_NAME.match(str(raw.get("name", ""))):
                continue
            e.update(name=raw["name"], software_primaryPurpose="source")
        elif kind == "security_Vulnerability":
            cves = [text_of(i["identifier"], 40) for i in _items(raw.get("externalIdentifier") if isinstance(raw.get("externalIdentifier"), list) else [raw.get("externalIdentifier")])
                    if str(_first(i, "externalIdentifierType", "identifierType") or "").lower() == "cve" and i.get("identifier")]
            found = re.search(r"(?:CVE-\d{4}-\d{4,}|GHSA(?:-\w{4}){3})", " ".join(str(raw.get(k) or "") for k in ("name", "summary")), re.I)
            name = cves[0] if cves else found.group(0) if found else ""
            if not name:
                continue
            e["externalIdentifier"] = [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": name}]
        elif kind.startswith("security_Vex") and "UnderInvestigation" not in kind:
            for new, names in (("security_justificationType", ("security_justificationType", "justificationType")),
                               ("security_impactStatement", ("security_impactStatement", "impactStatement")),
                               ("security_statusNotes", ("security_statusNotes", "statusNotes")),
                               ("security_actionStatement", ("security_actionStatement", "actionStatement"))):
                if _first(raw, *names):
                    e[new] = text_of(_first(raw, *names), 1000)
            links.append((e, raw))
            out.append(e)
            continue
        elif kind in ("Relationship", "LifecycleScopedRelationship"):
            links.append((e, raw))
            out.append(e)
            continue
        else:
            continue  # people, builds, files, annotations and everything unknown
        kept.update(_spdx3_ids(raw))
        out.append(e)
    dropped = set()
    for e, raw in links:  # only between things that are sent, or into another Yocto document
        def ok(i: str) -> bool:
            return i in kept or i.startswith("http://spdxdocs.org/openembedded-alias/")

        source, targets = [i for i in _spdx3_ids(raw.get("from") or []) if ok(i)], [i for i in _spdx3_ids(raw.get("to") or []) if ok(i)]
        if not source or not targets:
            dropped.add(id(e))
            continue
        e.update({"from": source if isinstance(raw.get("from"), list) else source[0], "to": targets,
                  "relationshipType": text_of(raw.get("relationshipType", ""), 60)})
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [e for e in out if id(e) not in dropped]}


def clean_cve_check(doc: dict) -> dict:
    packages = []
    for p in _items(doc.get("package")):
        issues = [{"id": text_of(i.get("id", ""), 40), "status": text_of(i["status"], 20),
                   **({"detail": text_of(i.get("detail") or i.get("description"), 300)} if i.get("detail") or i.get("description") else {})}
                  for i in _items(p.get("issue")) if str(i.get("status", "")).lower() in ("patched", "ignored")]
        if p.get("name") and issues:
            packages.append({"name": text_of(p["name"], 200), "issue": issues})
    return {"version": "1", "package": packages}


def clean_kernel_config(text: str) -> str | None:
    """Which options are on. The value of a text or number option (command line, host name, key paths) is not sent."""
    head = re.search(r"^#\s*(?:Linux/[\w.-]+\s+)?(?:\d+\.\d+[\w.+-]*)?\s*Kernel Configuration", text[:4000], re.M)
    if not head or "Automatically generated file; DO NOT EDIT." not in text[:4000]:
        return None
    lines = ["#", "# Automatically generated file; DO NOT EDIT.", " ".join(head.group(0).split()), "#"]
    for line in text.splitlines():
        line = line.strip()
        on = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", line)
        off = re.match(r"^#\s*(CONFIG_[A-Za-z0-9_]+) is not set", line)
        if on:
            value = on.group(2).strip()
            lines.append(f"{on.group(1)}={value}" if value in ("y", "m", "n", '""', "") else f'{on.group(1)}="set"')
        elif off:
            lines.append(f"# {off.group(1)} is not set")
    return "\n".join(lines) + "\n"


def clean_cve_status(text: str) -> str | None:
    """Only the CVE_STATUS settings of a recipe, a .conf or "bitbake -e" output, which can hold every variable of the build."""
    lines = [m.group(0) for m in RECIPE_NAME.finditer(text)][:1]
    found = [m.group(0) for m in STATUS_LINE.finditer(text)]
    for m in STATUS_GROUPS.finditer(text):
        found.append(m.group(0))
        for group in m.group("value").split():
            if re.fullmatch(r"[\w-]{1,100}", group):
                found += [g.group(0) for g in re.finditer(
                    rf"^[ \t]*{re.escape(group)}(?:\[status\])?[ \t]*[:?+.]?=[ \t]*[\"'][^\"']*[\"']", text, re.M)]
    if not found:
        return None
    return "\n".join(text_of(line.replace("\\\n", " "), 20_000) for line in lines + found) + "\n"


def clean_sources(names) -> str:
    """A list of source files of the kernel or boot loader, from the top of its source tree."""
    names = sorted({n.strip().replace("\\", "/") for n in names if isinstance(n, str) and SOURCE_NAME.match(n.strip().replace("\\", "/"))})
    if any(n.startswith("/") for n in names):  # built outside Yocto: cut the folder of the build machine
        folders = [n.rsplit("/", 1)[0].split("/") for n in names if n.startswith("/")]
        common = 0
        while all(len(f) > common and f[common] == folders[0][common] for f in folders):
            common += 1
        names = ["/".join(n.split("/")[common:]) if n.startswith("/") else n for n in names]
    return "\n".join(names) + "\n"


def _unzstd(data: bytes) -> bytes:
    """Yocto compresses these lists with zstd, which Python reads itself only from 3.14 on."""
    try:
        from compression import zstd

        return zstd.decompress(data)
    except ImportError:
        pass
    try:
        done = subprocess.run(["zstd", "-dcq"], input=data, capture_output=True, timeout=120, check=True)  # noqa: S603, S607
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("compressed with zstd, and this machine has no zstd program") from exc
    return done.stdout


def clean_file(name: str, data: bytes, all_sources: bool = False) -> tuple[str, bytes, str] | None:
    """(name to send, content to send, what it is), or None when Watch has no use for the file."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    lower = base.lower()
    if "debugsources.json" in lower:
        recipe = re.sub(r"-debugsources\.json.*$", "", base)
        if not all_sources and not KERNEL_OR_BOOT.match(recipe):
            return None
        listed = json.loads(_unzstd(data) if lower.endswith((".zstd", ".zst")) else data)
        paths = [p.split("/", 1)[1] for group in (listed.values() if isinstance(listed, dict) else []) for p in group or []
                 if isinstance(p, str) and "/" in p]
        return f"{recipe}.compiled-sources.txt", clean_sources(paths).encode(), "compiled source files"
    if lower.endswith(".compiled-sources.txt"):
        if not all_sources and not KERNEL_OR_BOOT.match(base):
            return None
        return base, clean_sources(data.decode("utf-8", "replace").splitlines()).encode(), "compiled source files"
    if CONFIG_NAME.match(lower):
        if data[:2] == b"\x1f\x8b":
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_FILE)
            base = re.sub(r"\.gz$", "", base, flags=re.I)
        config = clean_kernel_config(data.decode("utf-8", "replace"))
        if config is not None:
            return base, config.encode(), "kernel configuration"
    if is_status_name(lower):
        settings = clean_cve_status(data.decode("utf-8", "replace"))
        return (base, settings.encode(), "CVE_STATUS settings") if settings else None
    if not lower.endswith((".json", ".jsonld")):
        return None
    doc = json.loads(data)
    if not isinstance(doc, dict):
        return None
    if str(doc.get("bomFormat", "")).lower() == "cyclonedx":
        out = clean_cyclonedx(doc)
        only_vex = not out.get("components") and out.get("vulnerabilities")
        count = len(out.get("vulnerabilities" if only_vex else "components") or [])
        what = f"CycloneDX, {count} {'statements of the build' if only_vex else 'components'}"
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        out = clean_spdx2(doc, all_sources or bool(KERNEL_OR_BOOT.match(_recipe(base, doc.get("name")))))
        what = f"SPDX 2, {len(out['packages'])} packages"
    elif "spdx.org/rdf/3" in json.dumps(doc.get("@context", ""))[:2000]:
        title = next((e.get("name") for e in _items(doc.get("@graph")) if e.get("type") == "SpdxDocument"), "")
        out = clean_spdx3(doc, all_sources or bool(KERNEL_OR_BOOT.match(_recipe(base, title))))
        what = f"SPDX 3, {sum(e['type'] == 'software_Package' for e in out['@graph'])} packages"
    elif isinstance(doc.get("package"), list) and any("issue" in p for p in _items(doc["package"])):
        out = clean_cve_check(doc)
        if not out["package"]:
            return None
        what = "results of Yocto's cve-check"
    else:
        return None
    return base, json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode(), what


def _recipe(base: str, title) -> str:
    """recipe-linux-yocto.spdx.json -> linux-yocto"""
    name = re.sub(r"\.spdx(\.json)?$|\.json$", "", str(title or "") or base)
    return re.sub(r"^(recipe|build|package|runtime|static)-", "", name)


def read_source(source: Path):
    """(path, function that reads it) for each file in a folder or an archive, or for one file."""
    def limited(size: int, read):
        def inner() -> bytes:
            if size > MAX_FILE:
                raise Refused(f"larger than {MAX_FILE // 1024 // 1024} MB")
            return read()
        return inner

    if source.is_dir():
        for path in sorted(source.rglob("*")):
            if path.is_file() and not path.is_symlink():  # a link can lead out of the folder
                yield path.relative_to(source).as_posix(), limited(path.stat().st_size, path.read_bytes)
    elif zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    yield info.filename, limited(info.file_size, lambda i=info: archive.read(i))
    elif tarfile.is_tarfile(source):
        with tarfile.open(source) as archive:
            for member in archive:
                if member.isfile():
                    yield member.name, limited(member.size, lambda m=member: archive.extractfile(m).read())
    else:
        yield source.name, limited(source.stat().st_size, source.read_bytes)


def short_path(name: str, folders: dict[str, str]) -> str:
    """The image's own folder name, and nothing above it: enough to keep a bom.json with its vex.json."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    if len(parts) < 2:
        return parts[-1] if parts else "file"
    folder = "/".join(parts[:-1])
    if folder not in folders:
        last = re.sub(r"[^\w.+-]", "_", parts[-2])
        taken = set(folders.values())
        folders[folder] = next(x for x in (last, *(f"{last}-{n}" for n in range(2, 100_000))) if x not in taken)
    return f"{folders[folder]}/{parts[-1]}"


def prepare(source: Path, all_sources: bool = False) -> tuple[list[tuple[str, bytes, str]], list[tuple[str, str]], int]:
    """(files to send, files that could not be read with the reason, number of files left alone)."""
    send: list[tuple[str, bytes, str]] = []
    problems, left, folders, names = [], 0, {}, set()

    def take(name: str, read, single: bool) -> None:
        nonlocal left
        if not single and not wanted(name):
            left += 1
            return
        try:
            made = clean_file(name, read(), all_sources)
        except (Refused, ValueError, RecursionError, zlib.error, KeyError, TypeError, AttributeError) as exc:
            problems.append((name, str(exc) if isinstance(exc, Refused) else "could not be read"))
            return
        if made is None:
            left += 1
            return
        base, data, what = made
        text = data.decode("utf-8", "replace")
        for label, pattern in SECRETS.items():
            if pattern.search(text):
                raise Refused(f"{name} seems to contain {label}. Nothing was sent. Remove it from the build's output first.")
        path = short_path(name, folders)
        path = (path.rsplit("/", 1)[0] + "/" if "/" in path else "") + base
        number = 2
        while path in names:
            path, number = f"{number}/{path}" if number == 2 else f"{number}/{path.split('/', 1)[1]}", number + 1
        names.add(path)
        if len(send) >= MAX_FILES:
            raise Refused(f"More than {MAX_FILES:,} files. Give the folder of one image.")
        send.append((path, data, what))

    for name, read in read_source(source):
        take(name, read, single=source.is_file() and name == source.name)
    return send, problems, left


def prepare_extra(paths, all_sources: bool) -> list[tuple[str, bytes, str]]:
    """The files named one by one with --build and --vex, cleaned the same way."""
    out = []
    for path in map(Path, paths):
        send, problems, _ = prepare(path, all_sources=all_sources)
        if not send:
            raise Refused(f"{path} cannot be used ({problems[0][1] if problems else 'not a full kernel .config, a file with CVE_STATUS settings, a VEX or a list of kernel sources'}).")
        out += send
    return out


def pack(files: list[tuple[str, bytes, str]]) -> bytes:
    """One archive. Fixed times and owners: the same input gives the same bytes, so a retried upload matches."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", compresslevel=6, mtime=0) as packed, \
            tarfile.open(fileobj=packed, mode="w") as archive:
        for name, data, _ in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def multipart(fields: dict, files: list) -> tuple[bytes, str]:
    """files: [(field name, file name, bytes)]; a field may repeat. Empty fields are left out."""
    boundary = uuid.uuid4().hex
    out = io.BytesIO()
    for name, value in fields.items():
        if value in (None, ""):
            continue
        out.write(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for name, filename, data in files:
        safe = filename.replace('"', "_").replace("\r", "_").replace("\n", "_")
        out.write(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{safe}"\r\n'
                  "Content-Type: application/octet-stream\r\n\r\n".encode())
        out.write(data)
        out.write(b"\r\n")
    out.write(f"--{boundary}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={boundary}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # the token must never follow a redirect
        return None


def call(method: str, url: str, token: str, body: bytes | None = None, content_type: str = "",
         headers: dict | None = None, attempts: int = 5) -> tuple[int, dict]:
    """JSON request with retries on connection errors and 429/502/503/504 (Retry-After is honoured).
    A POST is retried only with an Idempotency-Key, so it can never run twice."""
    sent = {"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": CLIENT}
    if content_type:
        sent["Content-Type"] = content_type
    sent.update(headers or {})
    retry_ok = method == "GET" or "Idempotency-Key" in sent
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    delay = 2.0
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(url, data=body, method=method, headers=sent)  # noqa: S310
        try:
            with opener.open(request, timeout=300) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            if exc.code in RETRY_STATUS and retry_ok and attempt < attempts:
                wait = exc.headers.get("Retry-After", "") if exc.headers else ""
                time.sleep(min(60.0, float(wait)) if wait.isdigit() else delay)
                delay *= 2
                continue
            if 300 <= exc.code < 400:
                return exc.code, {"error": f"The server redirected to {exc.headers.get('Location', '?')}; use that "
                                           "address as --url (the token is never sent to a redirect)."}
            try:
                return exc.code, json.loads(exc.read() or b"{}")
            except ValueError:
                return exc.code, {"error": exc.reason}
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if retry_ok and attempt < attempts:
                time.sleep(delay)
                delay *= 2
                continue
            return 0, {"error": f"Could not reach {urllib.parse.urlsplit(url).netloc}: {getattr(exc, 'reason', exc)}"}
    return 0, {"error": "No answer."}


# Build metadata from the CI system's own variables


def ci_metadata(env=None) -> dict:
    """name, version (the tag), source_revision, repository_url, pipeline_url, build_id."""
    env = os.environ if env is None else env
    g = env.get
    if g("GITHUB_ACTIONS") == "true":
        server, repo, run = g("GITHUB_SERVER_URL", "https://github.com"), g("GITHUB_REPOSITORY", ""), g("GITHUB_RUN_ID", "")
        return {"name": "GitHub Actions", "version": g("GITHUB_REF_NAME", "") if g("GITHUB_REF_TYPE") == "tag" else "",
                "source_revision": g("GITHUB_SHA", ""), "repository_url": f"{server}/{repo}" if repo else "",
                "pipeline_url": f"{server}/{repo}/actions/runs/{run}" if repo and run else "",
                "build_id": f"github-{run}-{g('GITHUB_RUN_ATTEMPT', '1')}" if run else ""}
    if g("GITLAB_CI") == "true":
        return {"name": "GitLab CI", "version": g("CI_COMMIT_TAG", ""), "source_revision": g("CI_COMMIT_SHA", ""),
                "repository_url": g("CI_PROJECT_URL", ""), "pipeline_url": g("CI_PIPELINE_URL", ""),
                "build_id": f"gitlab-{g('CI_PIPELINE_ID')}" if g("CI_PIPELINE_ID") else ""}
    if g("TF_BUILD", "").lower() == "true":
        ref, build = g("BUILD_SOURCEBRANCH", ""), g("BUILD_BUILDID", "")
        project = f"{g('SYSTEM_COLLECTIONURI', '').rstrip('/')}/{urllib.parse.quote(g('SYSTEM_TEAMPROJECT', ''))}"
        return {"name": "Azure Pipelines", "version": ref[len("refs/tags/"):] if ref.startswith("refs/tags/") else "",
                "source_revision": g("BUILD_SOURCEVERSION", ""), "repository_url": g("BUILD_REPOSITORY_URI", ""),
                "pipeline_url": f"{project}/_build/results?buildId={build}" if build else "",
                "build_id": f"azure-{g('BUILD_BUILDNUMBER') or build}" if build else ""}
    if g("BITBUCKET_BUILD_NUMBER"):
        repo = g("BITBUCKET_GIT_HTTP_ORIGIN", "")
        return {"name": "Bitbucket Pipelines", "version": g("BITBUCKET_TAG", ""),
                "source_revision": g("BITBUCKET_COMMIT", ""), "repository_url": repo,
                "pipeline_url": f"{repo}/pipelines/results/{g('BITBUCKET_BUILD_NUMBER')}" if repo else "",
                "build_id": f"bitbucket-{g('BITBUCKET_BUILD_NUMBER')}"}
    if g("CIRCLECI") == "true":
        repo = g("CIRCLE_REPOSITORY_URL", "")
        return {"name": "CircleCI", "version": g("CIRCLE_TAG", ""), "source_revision": g("CIRCLE_SHA1", ""),
                "repository_url": repo if repo.startswith("http") else "", "pipeline_url": g("CIRCLE_BUILD_URL", ""),
                "build_id": f"circleci-{g('CIRCLE_BUILD_NUM')}" if g("CIRCLE_BUILD_NUM") else ""}
    if g("JENKINS_URL") or (g("BUILD_URL") and g("BUILD_TAG")):
        repo = g("GIT_URL", "")
        return {"name": "Jenkins", "version": g("TAG_NAME", ""), "source_revision": g("GIT_COMMIT", ""),
                "repository_url": repo if repo.startswith("http") else "", "pipeline_url": g("BUILD_URL", ""),
                "build_id": g("BUILD_TAG", "")}
    return {"name": "", "version": "", "source_revision": "", "repository_url": "", "pipeline_url": "", "build_id": ""}


# Reporting


def junit(summary: dict, label: str) -> str:
    """A JUnit report: one failed test case per finding that blocks the gate (GitLab, Jenkins, Azure)."""
    blocking = summary.get("gate", {}).get("blocking", [])
    suite = quoteattr("bswatch." + label)
    cases = []
    for item in blocking:
        name = f"{item['vulnerability']} in {item['component']} {item.get('version', '')}".strip()
        message = f"{item.get('priority', '')} {item.get('verdict', '')}: {item.get('reason', '')}"
        cases.append(f"  <testcase classname={suite} name={quoteattr(name)}>"
                     f"<failure message={quoteattr(message[:500])}>{escape(item.get('fix', '') or '')}</failure>"
                     "</testcase>")
    if not cases:
        cases.append(f'  <testcase classname={suite} name="security gate"/>')
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="ByteSilicon Watch security gate" '
            f'tests="{len(cases)}" failures="{len(blocking)}">\n' + "\n".join(cases) + "\n</testsuite>\n")


def markdown(summary: dict) -> str:
    v = summary.get("verdicts")
    gate = summary.get("gate", {})
    lines = [f"### ByteSilicon Watch: {summary.get('version', '')}",
             "", f"**Security gate: {'passed' if gate.get('result') == 'pass' else 'FAILED'}**", "",
             ]
    if v is None:
        counts = summary.get("open") or {}
        lines += ["| " + " | ".join(counts) + " |", "|" + "---:|" * len(counts), "| " + " | ".join(str(n) for n in counts.values()) + " |"]
    else:
        lines += ["| Applies | Needs review | Does not apply | Applies, known exploited |", "|---:|---:|---:|---:|",
                  f"| {v.get('applies', 0)} | {v.get('review', 0)} | {v.get('not_applicable', 0)} | "
                  f"{summary.get('applies_known_exploited', 0)} |"]
    changes = summary.get("changes")
    if changes:
        c, vv = changes["components"], changes["vulnerabilities"]
        lines += ["", f"Since {changes['previous']['version']}: {vv.get('newly_identified', 0)} new, "
                      f"{vv.get('resolved', 0)} resolved, {vv.get('still_present', 0)} still present; components "
                      f"{c.get('added', 0)} added, {c.get('removed', 0)} removed, {c.get('updated', 0)} updated."]
    if gate.get("blocking"):
        lines += ["", "| Vulnerability | Component | Priority | Fix |", "|---|---|---|---|"]
        for item in gate["blocking"][:20]:
            fix = (item.get("fix") or "").replace("|", "/")
            lines.append(f"| {item['vulnerability']} | {item['component']} {item.get('version', '')} | "
                         f"{item.get('priority', '')} | {fix} |")
    kernel = summary.get("kernel")
    if kernel:
        urgent = f", {kernel['missing']['urgent']:,} of them urgent" if kernel.get("missing") and kernel["missing"]["total"] else ""
        lines += ["", f"Linux {kernel['kernel']} of {kernel['vendor']}: {kernel['headline'] or 'not comparable'}{urgent}. "
                      f"[Kernel update report]({kernel['url']})"]
    if summary.get("record_url"):
        lines += ["", f"[Release security record]({summary['record_url']})"]
    return "\n".join(lines) + "\n"


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 2


def wait_job(token: str, job_url: str, deadline: float) -> tuple[int, dict | None]:
    last = ""
    while True:
        status, state = call("GET", job_url, token)
        if status != 200:
            return fail(f"Could not read the job (HTTP {status}): {state.get('error', '')}"), None
        if state.get("progress") and state["progress"] != last:
            last = state["progress"]
            print(f"  {state.get('percent', 0):3d}% {last}")
        if state.get("finished"):
            break
        if time.time() > deadline:
            return fail("Timed out waiting for the check."), None
        time.sleep(3)
    if state["status"] != "done":
        return fail(f"The check failed: {state.get('error')}"), None
    return 0, state


def no_hub(status: int, answer: dict) -> bool:
    """The organisation works with Watch alone."""
    text = str(answer.get("error", ""))
    return (status == 403 and "Hub" in text) or (status == 404 and text == "Not found.")


def github_outputs(path: str, summary: dict, args) -> None:
    v = summary.get("verdicts") or {}
    values = {"result": "failed" if summary["gate"]["result"] == "fail" else "passed", "applies": v.get("applies", ""),
              "needs-review": v.get("review", ""), "record-url": summary.get("record_url", ""), "vex": args.vex_out or ""}
    missing = (summary.get("kernel") or {}).get("missing") or {}
    values |= {"kernel-fixes-missing": missing.get("total", ""), "kernel-fixes-urgent": missing.get("urgent", "")}
    with open(path, "a", encoding="utf-8") as handle:
        handle.writelines(f"{key}={' '.join(str(value).split())}\n" for key, value in values.items())


def resolve_product(base: str, token: str, value: str) -> str | None:
    """Watch mode needs a product id: look a name up when one is given."""
    if value.isdigit():
        return value
    status, answer = call("GET", f"{base}/api/v1/products", token)
    if status != 200:
        return None
    hits = [p for p in answer.get("products", []) if p["name"].lower() == value.lower()]
    return str(hits[0]["id"]) if len(hits) == 1 else None


# Where a kernel may come from for the comparison. Any other address stays on this computer.
PUBLIC_KERNELS = re.compile(r"^(?:github\.com|gitlab\.com|git\.ti\.com|git\.kernel\.org|git\.yoctoproject\.org|source\.codeaurora\.org)/")
GIT_SOURCE = re.compile(rb"git\+?(?:https?|git|ssh)?://([\w.@:/~+-]{3,200}?)(?:;[\w=./;-]{0,200})?@([0-9a-f]{40})(?![0-9a-f])")


# The vendors' public repositories, for --kernel-source. The server knows the same ones (GET .../kernel with a wrong vendor lists them).
VENDOR_KERNELS = {
    "amd": "https://github.com/Xilinx/linux-xlnx", "altera": "https://github.com/altera-fpga/linux-socfpga",
    "microchip": "https://github.com/linux4microchip/linux", "nxp": "https://github.com/nxp-imx/linux-imx",
    "raspberrypi": "https://github.com/raspberrypi/linux", "renesas": "https://github.com/renesas-rz/rz_linux-cip",
    "rockchip": "https://github.com/rockchip-linux/kernel", "st": "https://github.com/STMicroelectronics/linux",
    "ti": "https://github.com/TexasInstruments/ti-linux-kernel", "yocto": "https://git.yoctoproject.org/linux-yocto",
    "stable": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"}


def patches_on(doc, commit: str) -> int | None:
    """How many patches the recipe of the kernel puts on top of its source. Yocto's SPDX 3 names a recipe's sources and patches as the
    inputs of one step. None: the file does not say."""
    if not isinstance(doc, dict) or not isinstance(doc.get("@graph"), list):
        return None
    items = [e for e in doc["@graph"] if isinstance(e, dict)]
    kernel = {e.get("spdxId") for e in items if str(e.get("software_downloadLocation", "")).endswith("@" + commit)}
    patches = {e.get("spdxId") for e in items if e.get("software_primaryPurpose") == "patch"}
    counts = [len(patches & to) for e in items if e.get("relationshipType") == "hasInput"
              for to in [{x for x in _items_of(e.get("to")) if isinstance(x, str)}] if kernel & to]
    return max(counts, default=None)


def _items_of(value) -> list:
    return value if isinstance(value, list) else [value]


def kernel_source(source: Path) -> tuple[str, str, int | None]:
    """(public repository, commit, patches on top) of the kernel, as the build's SBOM names them, or ("", "", None). Addresses are never
    part of what is sent, so this is read apart, and only when --kernel asks for it. Certain only when exactly one kernel is named."""
    found, patches = set(), []
    for name, read in read_source(source):
        if not name.lower().endswith(".json"):
            continue
        try:
            data = read()
        except (Refused, OSError):
            continue
        here = set()
        for address, commit in GIT_SOURCE.findall(data):
            address = re.sub(r"(?:\.git)?/*$", "", address.decode("ascii", "replace").rsplit("@", 1)[-1])
            last = "/".join(address.lower().split("/")[-2:])
            if re.search(r"linux|kernel", last) and not re.search(r"cache|meta|firmware|headers|tools|module", last):
                here.add((address, commit.decode()))
        found |= here
        if here:
            try:
                patches += [n for _, c in here if (n := patches_on(json.loads(data), c)) is not None]
            except (ValueError, RecursionError):
                pass
    if len(found) != 1:
        return "", "", None
    address, commit = found.pop()
    known = max(patches, default=None)
    return (f"https://{address}", commit, known) if PUBLIC_KERNELS.match(address.lower()) else ("", "", known)


class NoBase(Exception):
    """Why the vendor's commit was not found, for the person who reads the log."""


def _git(folder, *args, timeout: int = 120, ok=(0,)) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_DEFAULT_HASH": "sha1", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}
    try:
        done = subprocess.run(["git", "-C", str(folder), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,  # noqa: S607
                              timeout=timeout, env=env, check=False)
    except FileNotFoundError:
        raise NoBase("Git is not installed here") from None
    except subprocess.TimeoutExpired:
        raise NoBase("the vendor's server took too long") from None
    if done.returncode not in ok:
        raise NoBase(done.stderr.decode("utf-8", "replace").strip()[-300:] or f"git {args[0]} failed")
    return done.stdout.decode("utf-8", "replace") if ok == (0,) else str(done.returncode)


def _version_at(folder, commit: str) -> str:
    text = _git(folder, "show", f"{commit}:Makefile")
    found = dict(re.findall(r"^(VERSION|PATCHLEVEL|SUBLEVEL)[ \t]*=[ \t]*(\d+)", text[:4000], re.M))
    if "VERSION" not in found or "PATCHLEVEL" not in found:
        raise NoBase("this folder holds no Linux kernel")
    return ".".join(found.get(k, "0") for k in ("VERSION", "PATCHLEVEL", "SUBLEVEL"))


def kernel_base(folder: Path, repository: str) -> tuple[str, int, bool]:
    """(the newest commit of a kernel source folder that is also in the vendor's public repository, how many commits come after it,
    whether files are changed without a commit). Everything happens on this computer. Of the vendor only the list of commits since the
    last public "Linux x.y.z" is loaded, into an empty temporary folder, so its server learns nothing about the folder."""
    head = _git(folder, "rev-parse", "HEAD").strip()
    version = _version_at(folder, head)
    line = ".".join(version.split(".")[:2])
    public = _git(folder, "log", "-1", "--format=%H %ct", f"--grep=^Linux {re.escape(line)}\\(\\.[0-9]*\\)\\?$", head).split()
    if not public:
        raise NoBase(f"its history does not reach back to a public Linux {line} (with actions/checkout: fetch-depth: 0)")
    if repository == VENDOR_KERNELS["stable"]:
        base = public[0]
    else:
        ours = _git(folder, "rev-list", "--first-parent", head, f"^{public[0]}").split()
        ours += _git(folder, "rev-list", "--topo-order", head, f"^{public[0]}").split()
        base = ""
        for theirs in _vendor_commits(repository, line, int(public[1])):
            base = base or next((c for c in ours if c in theirs), "")
            if base:
                break
        if not base:
            raise NoBase(f"none of its commits since the last public Linux {line} is in the vendor's repository today. Give the commit with "
                         "--kernel-ref")
    held = _version_at(folder, base)
    if held != version:
        raise NoBase(f"it is Linux {version}, but the vendor's newest commit in it is Linux {held}: you merged newer public versions "
                     "yourselves. Such a kernel cannot be compared yet")
    changed = _git(folder, "diff", "--quiet", "HEAD", "--", ok=(0, 1), timeout=600) == "1"
    return base, int(_git(folder, "rev-list", "--count", f"{base}..{head}")), changed


def _vendor_commits(repository: str, line: str, since: int):
    """The commits of each of the vendor's branches for the line since then, one branch after the other: a few seconds and a megabyte
    each. Then its newest tags, for a branch that has been rewritten."""
    with tempfile.TemporaryDirectory(prefix="bswatch-kernel-") as made:
        _git(made, "init", "-q", "--bare", ".")
        _git(made, "remote", "add", "origin", repository)
        names = [x.split("\t")[1] for x in _git(made, "ls-remote", "--heads", "--tags", "origin").splitlines() if not x.endswith("^{}")]
        near = [n for n in names if re.search(rf"(?<![\d.]){re.escape(line)}(?!\d)", n) and not re.search(r"/v?[\d.]+(?:-rc\d+)?$", n)]
        heads = [n for n in near if n.startswith("refs/heads/")] or [n for n in names if n.startswith("refs/heads/")]
        for group in (heads[:40], [n for n in reversed(near) if n.startswith("refs/tags/")][:40]):
            commits: set[str] = set()
            for name in group:
                try:
                    _git(made, "fetch", "-q", "--no-tags", "--filter=tree:0", f"--shallow-since={since - 1}", "origin", f"+{name}:refs/vendor/at",
                         timeout=300)
                except NoBase:
                    continue  # nothing new on this branch since then
                commits |= set(_git(made, "rev-list", "refs/vendor/at").split())
            yield commits


def which_kernel(args, source: Path) -> dict:
    """What the server is told about the kernel, and one line for the log. Never a private address, name or commit."""
    kernel = {"vendor": args.kernel_vendor, "repository": args.kernel_repository, "ref": args.kernel_ref}
    named, commit, patches = kernel_source(source)
    if not any(kernel.values()):
        kernel["repository"], kernel["ref"] = named, commit
    if patches is not None and kernel["ref"] in ("", commit):
        kernel |= {"own_patches": patches, "own_found": "sbom"}
    if args.kernel_source:
        repository = kernel["repository"] or VENDOR_KERNELS.get(kernel["vendor"], "")
        try:
            if not repository:
                raise NoBase("say whose kernel it is: --kernel-vendor or --kernel-repository")
            if not Path(args.kernel_source).is_dir():
                raise NoBase("there is no such folder")
            base, count, changed = kernel_base(Path(args.kernel_source), repository)
            kernel |= {"ref": base, "own_patches": count, "own_found": "git"}
            if changed:
                kernel["own_changes"] = True
            print(f"  {args.kernel_source}: based on the vendor's commit {base}, {count} own commit{'' if count == 1 else 's'} on top"
                  + (", and changes without a commit" if changed else ""))
        except NoBase as exc:
            print(f"The vendor's commit was not found in {args.kernel_source}: {exc}.", file=sys.stderr)
    if args.kernel_own_patches:
        kernel["own_changes"] = args.kernel_own_patches == "true"
    if kernel["repository"]:
        print(f"  for the kernel comparison: {kernel['repository']}, commit {kernel['ref'] or 'the newest'}")
    if kernel.get("own_patches") is not None and kernel["own_found"] == "sbom":
        print(f"  patches on top of it, by the SBOM: {kernel['own_patches']} (only the number is sent)")
    return kernel


def compare_kernel(base: str, token: str, summary: dict, wanted: dict, deadline: float) -> None:
    """Never fails the build: the vendor's server may be away, and the gate has its own rules."""
    address = f"{base}/api/v1/hub/releases/{summary['id']}/kernel"
    status, answer = call("POST", address, token, json.dumps(wanted).encode(), "application/json")
    if status != 202:
        print(f"The kernel was not compared (HTTP {status}): {answer.get('error', '')}", file=sys.stderr)
        return
    print("Comparing the kernel; this takes one to three minutes.")
    code, _ = wait_job(token, answer["status_url"], deadline)
    if code:
        return
    status, kernel = call("GET", address, token)
    if status != 200:
        print(f"Could not read the kernel update report (HTTP {status}): {kernel.get('error', '')}", file=sys.stderr)
        return
    summary["kernel"] = kernel
    print(f"Linux {kernel['kernel']} of {kernel['vendor']} compared with {kernel['compared_with']}: {kernel['headline'] or 'not comparable'}.")
    if kernel.get("missing") and kernel["missing"]["total"]:
        print(f"  {kernel['missing']['urgent']} of them urgent; {kernel['conflicts']['files_in_this_product']} files do not fit.")
    print(f"  {kernel['url']}")


def main(argv=None, env=None) -> int:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("path", help="SBOM file, archive, or build folder (e.g. tmp/deploy)")
    parser.add_argument("--url", default=env.get("BSWATCH_URL"), help="Watch address (or $BSWATCH_URL)")
    parser.add_argument("--product", default=env.get("BSWATCH_PRODUCT"),
                        help="Product id, Hub product code or exact name (or $BSWATCH_PRODUCT)")
    parser.add_argument("--version", default="", help="Version label (default: the CI tag)")
    parser.add_argument("--hub", action="store_true", default=env.get("BSWATCH_HUB") in ("1", "true"),
                        help="Record a Product Security Hub release (or $BSWATCH_HUB=1)")
    parser.add_argument("--auto", action="store_true", help="Use the Hub when the organisation has it, else Watch alone")
    parser.add_argument("--preview", metavar="DIR", help="Write what would be sent to this folder and send nothing")
    parser.add_argument("--no-build-info", action="store_true", default=env.get("BSWATCH_BUILD_INFO") == "0",
                        help="Do not send the commit and the addresses of the repository and the pipeline run")
    parser.add_argument("--all-sources", action="store_true",
                        help="Send the lists of compiled files of every recipe, not only of the kernel and boot loader")
    parser.add_argument("--variant", default="", help="Hub: hardware variant name")
    parser.add_argument("--build-id", default="", help="Build identifier (default: from the CI)")
    parser.add_argument("--source-revision", default="", help="Commit or tag (default: from the CI)")
    parser.add_argument("--repository-url", default="", help="Source repository address (default: from the CI)")
    parser.add_argument("--pipeline-url", default="", help="This pipeline run's address (default: from the CI)")
    parser.add_argument("--build-date", default="", help="YYYY-MM-DD (default: today)")
    parser.add_argument("--replace", action="store_true", help="Watch: replace the SBOM of an existing version")
    parser.add_argument("--released", default="", help="Release date YYYY-MM-DD")
    parser.add_argument("--vex", help="Separate CycloneDX VEX file")
    parser.add_argument("--images", default="", help="Only these images, comma separated (default: every image)")
    parser.add_argument("--build", action="append", default=[],
                        help="Kernel .config, CVE_STATUS file or compiled-source list; repeat for several")
    parser.add_argument("--fail-on", default="P0", help="Priorities that fail the gate (default P0; '' never fails)")
    parser.add_argument("--fail-on-kev", action="store_true", help="Also fail on known-exploited findings")
    parser.add_argument("--fail-on-review", action="store_true", help="Hub: also fail while findings need review")
    parser.add_argument("--fail-on-modification", action="store_true",
                        help="Hub: also fail while nobody has decided whether the release needs a new CRA assessment")
    parser.add_argument("--kernel", action="store_true",
                        help="Hub: compare the vendor's kernel with the newest version of its line (which kernel: from the SBOM, or below)")
    parser.add_argument("--kernel-ref", default="", help="The commit (or tag, branch) your build used")
    parser.add_argument("--kernel-vendor", default="", help="Whose kernel: ti, nxp, raspberrypi, st, ... (default: from the SBOM)")
    parser.add_argument("--kernel-repository", default="", help="Or the address of a public repository on github.com or gitlab.com")
    parser.add_argument("--kernel-source", metavar="FOLDER", default="",
                        help="Your own Git copy of the kernel: the vendor's commit it is based on is found in its history, on this computer")
    parser.add_argument("--kernel-own-patches", choices=["true", "false", ""], default="",
                        help="Say whether you change the vendor's kernel yourselves, when neither the SBOM nor --kernel-source shows it")
    parser.add_argument("--vex-out", help="Write the version's VEX here after the check")
    parser.add_argument("--vex-format", default="cyclonedx", choices=["cyclonedx", "openvex", "csaf"])
    parser.add_argument("--summary-out", help="Write the result as JSON here")
    parser.add_argument("--record-out", help="Hub: write the release security record (JSON) here")
    parser.add_argument("--junit-out", help="Write a JUnit report of blocking findings here")
    parser.add_argument("--timeout", type=int, default=1800, help="Seconds to wait for the check")
    args = parser.parse_args(argv)

    source = Path(args.path)
    if not source.exists():
        return fail(f"{source} does not exist.")
    try:
        found, problems, left = prepare(source, all_sources=args.all_sources)
        build = prepare_extra(args.build, args.all_sources)
        vex = prepare_extra([args.vex] if args.vex else [], args.all_sources)
    except (Refused, OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        return fail(str(exc))
    for name, reason in problems:
        print(f"  left out: {name} ({reason})")
    if not any(what.startswith(("CycloneDX", "SPDX")) for _, _, what in found):
        return fail(f"No SBOM found in {source}. Watch reads CycloneDX and SPDX in JSON.")
    print(f"What Watch gets ({left} other file{'' if left == 1 else 's'} not needed, left alone):")
    for name, data, what in [*found, *build, *vex][:40]:
        print(f"  {name}: {what}, {len(data) / 1000:,.0f} KB")
    if len(found) > 40:
        print(f"  and {len(found) - 40} more")
    ask_kernel = args.kernel or args.kernel_ref or args.kernel_vendor or args.kernel_repository or args.kernel_source
    kernel = which_kernel(args, source) if ask_kernel else {}
    if args.preview:
        folder = Path(args.preview)
        for name, data, _ in [*found, *build, *vex]:
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        print(f"Preview: exactly this would be sent, it is in {folder}. Nothing was sent.")
        return 0

    token = env.get("BSWATCH_TOKEN", "")
    if not token or not args.url:
        return fail("Set BSWATCH_TOKEN (and --url or BSWATCH_URL).")
    if not args.product:
        return fail("Give --product (or BSWATCH_PRODUCT).")
    base = args.url.rstrip("/")
    if not base.startswith("https://") and not base.startswith(("http://localhost", "http://127.0.0.1")):
        return fail("Use an https:// address; the token must not travel in clear text.")
    ci = ci_metadata(env)
    version = args.version or ci["version"]
    if not version:
        return fail("Give --version: this is not a tag build, so there is no tag to use.")
    single = len(found) == 1
    files = [("file", found[0][0].rsplit("/", 1)[-1] if single else "build.tar.gz", found[0][1] if single else pack(found))]
    files += [("vex", name, data) for name, data, _ in vex] + [("build", name, data) for name, data, _ in build]
    deadline = time.time() + args.timeout
    if ci["name"]:
        print(f"Running on {ci['name']}.")

    hub = args.hub or args.auto
    if hub:
        meta = {"build_id": args.build_id or ci["build_id"],
                "source_revision": args.source_revision or ci["source_revision"],
                "repository_url": args.repository_url or ci["repository_url"],
                "pipeline_url": args.pipeline_url or ci["pipeline_url"],
                "build_date": args.build_date or datetime.date.today().isoformat(), "release_date": args.released}
        if args.no_build_info:
            meta.update(source_revision=args.source_revision, repository_url=args.repository_url, pipeline_url=args.pipeline_url)
        fields = {"product": args.product, "version": version, "variant": args.variant, "images": args.images, **meta}
        body, content_type = multipart(fields, files)
        key = hashlib.sha256(json.dumps([fields, [hashlib.sha256(d).hexdigest() for _, _, d in files]],
                                        sort_keys=True).encode()).hexdigest()
        status, answer = call("POST", f"{base}/api/v1/watch/assessments", token, body, content_type,
                              headers={"Idempotency-Key": f"ci-{key[:60]}"})
        if args.auto and not args.hub and no_hub(status, answer):
            hub = False
    if hub:
        if status != 202:
            detail = answer.get("errors") or answer.get("error", answer)
            return fail(f"Upload refused (HTTP {status}): {detail}")
        print(f"Release {version} {'created' if answer.get('created') else 'updated'}; checking (job {answer['job']}).")
        code, _ = wait_job(token, answer["status_url"], deadline)
        if code:
            return code
        query = urllib.parse.urlencode({"fail_on": args.fail_on, "fail_on_kev": int(args.fail_on_kev),
                                        "fail_on_review": int(args.fail_on_review),
                                        "fail_on_modification": int(args.fail_on_modification)})
        while True:
            status, summary = call("GET", f"{answer['summary_url']}?{query}", token)
            if status != 200:
                return fail(f"Could not read the release summary (HTTP {status}): {summary.get('error', '')}")
            if not summary.get("pending"):
                break
            if time.time() > deadline:
                return fail("Timed out waiting for the Hub's assessment.")
            time.sleep(5)
        version_id = summary["watch_version"]
        v = summary["verdicts"]
        print(f"{v['applies']} apply, {v['review']} need review, {v['not_applicable']} do not apply"
              f" ({summary.get('applies_known_exploited', 0)} that apply are known exploited).")
        if summary.get("modification") and summary["modification"]["compared_with"]:
            m = summary["modification"]
            decided = m["conclusion"] and m["approval"] == "approved"
            print(f"New CRA assessment? {m['conclusion'].replace('_', ' ') + ', decided' if decided else m['label']}"
                  f" (compared with {m['compared_with']['label']}).")
        if summary.get("changes"):
            vv = summary["changes"]["vulnerabilities"]
            print(f"Since {summary['changes']['previous']['version']}: {vv['newly_identified']} new, "
                  f"{vv['resolved']} resolved, {vv['still_present']} still present.")
        gate = summary["gate"]
        if ask_kernel:
            compare_kernel(base, token, summary, kernel, deadline)
        if args.record_out:
            status, record = call("GET", f"{base}/api/v1/hub/releases/{summary['id']}/record", token)
            if status == 200:
                Path(args.record_out).write_text(json.dumps(record, indent=2))
                print(f"Release security record written to {args.record_out}.")
            else:
                print(f"Could not fetch the release security record (HTTP {status}).", file=sys.stderr)
        print(f"Release security record: {summary['record_url']}")
    else:
        if ask_kernel:
            print("The kernel is not compared: that needs the Product Security Hub.", file=sys.stderr)
        product = resolve_product(base, token, args.product)
        if product is None:
            return fail(f"No single Watch product is called {args.product!r}; give its id.")
        fields = {"version": version, "released": args.released, "replace": "1" if args.replace or args.auto else "",
                  "images": args.images}
        body, content_type = multipart(fields, files)
        status, answer = call("POST", f"{base}/api/v1/products/{product}/uploads", token, body, content_type)
        if status != 202:
            return fail(f"Upload refused (HTTP {status}): {answer.get('error', answer)}")
        print(f"Uploaded; checking (job {answer['job']}).")
        code, state = wait_job(token, answer["status_url"], deadline)
        if code:
            return code
        result = state["result"]
        print(f"{result.get('components', 0)} components, {result.get('findings', 0)} findings, "
              f"{result.get('new', 0)} new.")
        for note in result.get("notes") or []:
            print(f"  note: {note}")
        version_id = result["version_id"]
        query = f"fail_on={args.fail_on}" + ("&fail_on_kev=1" if args.fail_on_kev else "")
        status, summary = call("GET", f"{base}/api/v1/versions/{version_id}/summary?{query}", token)
        if status != 200:
            return fail(f"Could not read the summary (HTTP {status}).")
        print("Open: " + ", ".join(f"{k} {n}" for k, n in summary["open"].items())
              + f"; {summary['needs_triage']} need triage.")
        summary["version"] = version
        gate = {"result": summary["gate"], "blocking": [
            {"vulnerability": b["vuln_id"], "component": b["component"], "priority": b["priority"],
             "verdict": "untriaged", "reason": b["url"], "fix": ""} for b in summary["blocking"]]}
        summary["gate"] = gate

    if args.vex_out:
        status, vex = call("GET", f"{base}/api/v1/versions/{version_id}/vex/{args.vex_format}", token)
        if status == 200:
            Path(args.vex_out).write_text(json.dumps(vex, indent=2))
            print(f"VEX written to {args.vex_out}.")
        else:
            print(f"Could not fetch the VEX (HTTP {status}).", file=sys.stderr)
    if args.summary_out:
        Path(args.summary_out).write_text(json.dumps(summary, indent=2))
    if args.junit_out:
        Path(args.junit_out).write_text(junit(summary, re.sub(r"[^\w.-]", "_", str(version))))
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write(markdown(summary))
    if env.get("GITHUB_OUTPUT"):
        github_outputs(env["GITHUB_OUTPUT"], summary, args)
    if gate["result"] == "fail" and (args.fail_on or args.fail_on_kev or args.fail_on_review or args.fail_on_modification):
        if gate.get("modification"):
            print(f"Gate FAILED: {gate['modification']} Open the release's modification check in the Hub.", file=sys.stderr)
        if gate["blocking"]:
            print(f"Gate FAILED: {len(gate['blocking'])} finding(s) block the release:", file=sys.stderr)
        for item in gate["blocking"][:20]:
            print(f"  {item['priority']} {item['vulnerability']} in {item['component']}: "
                  f"{item.get('fix') or item['reason']}", file=sys.stderr)
        return 1
    print("Gate passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
