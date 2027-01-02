"""CycloneDX 1.6 cryptography bill of materials."""

from __future__ import annotations

import re
import uuid
from typing import Any

from qready import __version__
from qready.app.scan import ScanResult
from qready.core.models import AlgorithmRecord, AssetType, Deadline, Finding, Severity

_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
_PADDINGS = {
    "pkcs5": "pkcs5",
    "pkcs5padding": "pkcs5",
    "pkcs7": "pkcs7",
    "pkcs1v15": "pkcs1v15",
    "pkcs1": "pkcs1v15",
    "pkcs1padding": "pkcs1v15",
    "oaep": "oaep",
}
_FUNCTIONS = {
    "generate",
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "tag",
    "keyderive",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
}


def _ref(kind: str, name: str) -> str:
    return f"crypto/{kind}/" + re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")


def _padding(raw: str | None) -> str | None:
    if raw is None:
        return None
    key = raw.lower().replace("-", "").replace("_", "")
    if key.startswith("oaep"):
        return "oaep"
    return _PADDINGS.get(key, "other")


def _algorithm_component(algo: AlgorithmRecord) -> dict[str, Any]:
    props: dict[str, Any] = {"primitive": algo.primitive}
    param = algo.key_size or (
        algo.name.rsplit("-", 1)[-1] if algo.family in {"ML-KEM", "ML-DSA"} else None
    )
    if param:
        props["parameterSetIdentifier"] = str(param)
    if algo.curve:
        props["curve"] = algo.curve
    if algo.mode:
        props["mode"] = algo.mode if algo.mode in _MODES else "other"
    if (padding := _padding(algo.padding)) is not None:
        props["padding"] = padding
    if algo.classical_security is not None:
        props["classicalSecurityLevel"] = algo.classical_security
    if algo.nist_quantum_level is not None:
        props["nistQuantumSecurityLevel"] = algo.nist_quantum_level
    return {
        "type": "cryptographic-asset",
        "bom-ref": _ref("algorithm", algo.name),
        "name": algo.name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
        "properties": [
            {"name": "qready:quantum-status", "value": algo.status},
            {"name": "qready:replacement", "value": algo.replacement},
        ],
    }


def _occurrence(f: Finding) -> dict[str, Any]:
    occ: dict[str, Any] = {"location": f.location.path, "additionalContext": f.rule_id}
    if f.location.line is not None:
        occ["line"] = f.location.line
    if f.location.column is not None:
        occ["offset"] = f.location.column
    return occ


def to_cbom(result: ScanResult) -> dict[str, Any]:
    components: dict[str, dict[str, Any]] = {}
    worst: dict[str, Severity] = {}
    functions: dict[str, set[str]] = {}
    due: dict[str, Deadline] = {}

    def add_algorithm(algo: AlgorithmRecord) -> str:
        ref = _ref("algorithm", algo.name)
        components.setdefault(ref, _algorithm_component(algo))
        return ref

    def note(ref: str, f: Finding) -> None:
        comp = components[ref]
        comp.setdefault("evidence", {"occurrences": []})["occurrences"].append(_occurrence(f))
        if ref not in worst or f.severity.rank < worst[ref].rank:
            worst[ref] = f.severity
        functions.setdefault(ref, set()).update(fn for fn in f.crypto_functions if fn in _FUNCTIONS)
        #one asset seen in several places is due at its earliest date
        d = f.deadline
        if d is not None and (ref not in due or d.migrate_by < due[ref].migrate_by):
            due[ref] = d

    for f in result.findings:
        if f.asset_type is AssetType.ALGORITHM and f.algorithm is not None:
            note(add_algorithm(f.algorithm), f)
        elif f.asset_type is AssetType.CERTIFICATE and f.certificate is not None:
            cert = f.certificate
            ref = _ref("certificate", cert.fingerprint_sha256)
            props: dict[str, Any] = {
                "subjectName": cert.subject,
                "issuerName": cert.issuer,
                "notValidBefore": cert.not_before.isoformat(),
                "notValidAfter": cert.not_after.isoformat(),
                "certificateFormat": "X.509",
            }
            if cert.signature_algorithm is not None:
                props["signatureAlgorithmRef"] = add_algorithm(cert.signature_algorithm)
            if cert.public_key_algorithm is not None:
                alg_ref = add_algorithm(cert.public_key_algorithm)
                key_ref = _ref("key", f"spki-{cert.fingerprint_sha256}")
                key_props: dict[str, Any] = {"type": "public-key", "algorithmRef": alg_ref}
                if cert.public_key_algorithm.key_size:
                    key_props["size"] = cert.public_key_algorithm.key_size
                components.setdefault(
                    key_ref,
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": key_ref,
                        "name": f"public key of {cert.subject}"[:200],
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": key_props,
                        },
                    },
                )
                props["subjectPublicKeyRef"] = key_ref
            components.setdefault(
                ref,
                {
                    "type": "cryptographic-asset",
                    "bom-ref": ref,
                    "name": cert.subject[:200] or cert.fingerprint_sha256,
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": props,
                    },
                    "properties": [{"name": "qready:sha256", "value": cert.fingerprint_sha256}],
                },
            )
            note(ref, f)
        elif f.asset_type is AssetType.KEY and f.key is not None:
            ident = f.key.fingerprint_sha256 or f.id
            ref = _ref("key", f"{f.key.kind}-{ident}")
            key_props = {"type": f"{f.key.kind}-key"}
            if f.algorithm is not None:
                key_props["algorithmRef"] = add_algorithm(f.algorithm)
                if f.algorithm.key_size:
                    key_props["size"] = f.algorithm.key_size
            components.setdefault(
                ref,
                {
                    "type": "cryptographic-asset",
                    "bom-ref": ref,
                    "name": f"{f.key.kind} key ({f.algorithm.name if f.algorithm else 'unknown'})",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": key_props,
                    },
                },
            )
            note(ref, f)

    for ref, comp in components.items():
        if (
            ref in functions
            and functions[ref]
            and "algorithmProperties" in comp["cryptoProperties"]
        ):
            comp["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] = sorted(
                functions[ref]
            )
        if ref in worst:
            comp.setdefault("properties", []).append(
                {"name": "qready:severity", "value": worst[ref].value}
            )
        if ref in due:
            d = due[ref]
            comp.setdefault("properties", []).extend(
                [
                    {"name": "qready:migrate-by", "value": d.migrate_by.isoformat()},
                    {"name": "qready:deadline-profile", "value": d.profile},
                    {"name": "qready:deadline-source", "value": d.source},
                ]
            )

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": result.finished_at.isoformat(),
            "tools": {
                "components": [{"type": "application", "name": "qready", "version": __version__}]
            },
            "component": {"type": "application", "bom-ref": "target", "name": result.target},
        },
        "components": sorted(components.values(), key=lambda c: c["bom-ref"]),
    }
