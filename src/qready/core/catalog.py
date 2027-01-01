"""Algorithm catalogue: what an algorithm name means and how quantum computers affect it.

Security levels follow NIST: classical strength from SP 800-57 Part 1, quantum
categories from the PQC evaluation criteria (1 = AES-128 key search,
2 = SHA-256 collision, 3 = AES-192, 4 = SHA-384 collision, 5 = AES-256).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import StrEnum


class Primitive(StrEnum):
    """Subset of the CycloneDX 1.6 `primitive` enumeration."""

    PKE = "pke"
    SIGNATURE = "signature"
    KEY_AGREE = "key-agree"
    KEM = "kem"
    BLOCK_CIPHER = "block-cipher"
    STREAM_CIPHER = "stream-cipher"
    AE = "ae"
    HASH = "hash"
    MAC = "mac"
    KDF = "kdf"
    OTHER = "other"


class Threat(StrEnum):
    SHOR = "shor"
    GROVER = "grover"
    NONE = "none"


class QuantumStatus(StrEnum):
    CLASSICALLY_BROKEN = "classically-broken"
    QUANTUM_VULNERABLE = "quantum-vulnerable"
    QUANTUM_WEAKENED = "quantum-weakened"
    QUANTUM_RESISTANT = "quantum-resistant"
    UNKNOWN = "unknown"


_PQ_KEM = "ML-KEM-768 (FIPS 203), hybrid X25519MLKEM768 during the transition"
_PQ_SIG = "ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for long-lived roots and firmware"
_PQ_BOTH = "ML-KEM-768 for encryption and key transport, ML-DSA-65 for signatures"
_SYM = "AES-256-GCM or ChaCha20-Poly1305"
_HASH = "SHA-256 or SHA3-256 (SHA-384 where CNSA 2.0 applies)"


@dataclass(frozen=True, slots=True)
class Family:
    name: str
    primitive: Primitive
    threat: Threat
    replacement: str
    classically_broken: bool = False
    min_key_size: int | None = None


FAMILIES: dict[str, Family] = {
    f.name: f
    for f in (
        Family("RSA", Primitive.PKE, Threat.SHOR, _PQ_BOTH, min_key_size=2048),
        Family("DH", Primitive.KEY_AGREE, Threat.SHOR, _PQ_KEM, min_key_size=2048),
        Family("DSA", Primitive.SIGNATURE, Threat.SHOR, _PQ_SIG, min_key_size=2048),
        Family("EC", Primitive.OTHER, Threat.SHOR, _PQ_BOTH),
        Family("ECDSA", Primitive.SIGNATURE, Threat.SHOR, _PQ_SIG),
        Family("ECDH", Primitive.KEY_AGREE, Threat.SHOR, _PQ_KEM),
        Family("EdDSA", Primitive.SIGNATURE, Threat.SHOR, _PQ_SIG),
        Family("AES", Primitive.BLOCK_CIPHER, Threat.GROVER, "AES-256"),
        Family("ChaCha20-Poly1305", Primitive.AE, Threat.GROVER, "no change needed"),
        Family("3DES", Primitive.BLOCK_CIPHER, Threat.GROVER, _SYM, classically_broken=True),
        Family("DES", Primitive.BLOCK_CIPHER, Threat.GROVER, _SYM, classically_broken=True),
        Family("Blowfish", Primitive.BLOCK_CIPHER, Threat.GROVER, _SYM, classically_broken=True),
        Family("RC4", Primitive.STREAM_CIPHER, Threat.GROVER, _SYM, classically_broken=True),
        Family("RC2", Primitive.BLOCK_CIPHER, Threat.GROVER, _SYM, classically_broken=True),
        Family("MD5", Primitive.HASH, Threat.GROVER, _HASH, classically_broken=True),
        Family("MD4", Primitive.HASH, Threat.GROVER, _HASH, classically_broken=True),
        Family("SHA-1", Primitive.HASH, Threat.GROVER, _HASH, classically_broken=True),
        Family("SHA-2", Primitive.HASH, Threat.GROVER, "no change needed"),
        Family("SHA-3", Primitive.HASH, Threat.GROVER, "no change needed"),
        Family("BLAKE2", Primitive.HASH, Threat.GROVER, "no change needed"),
        Family("HMAC", Primitive.MAC, Threat.GROVER, "no change needed"),
        Family("PBKDF2", Primitive.KDF, Threat.GROVER, "no change needed"),
        Family("HKDF", Primitive.KDF, Threat.GROVER, "no change needed"),
        Family("ML-KEM", Primitive.KEM, Threat.NONE, "no change needed"),
        Family("ML-DSA", Primitive.SIGNATURE, Threat.NONE, "no change needed"),
        Family("SLH-DSA", Primitive.SIGNATURE, Threat.NONE, "no change needed"),
        Family("X25519MLKEM768", Primitive.KEM, Threat.NONE, "no change needed"),
        Family("SecP256r1MLKEM768", Primitive.KEM, Threat.NONE, "no change needed"),
        Family("SecP384r1MLKEM1024", Primitive.KEM, Threat.NONE, "no change needed"),
        Family(
            "sntrup761x25519",
            Primitive.KEM,
            Threat.NONE,
            "mlkem768x25519-sha256, the NIST-standardised hybrid (OpenSSH 9.9 and later)",
        ),
    )
}

#name, classical bits, family hint when the curve is used without a scheme name
_CURVES: dict[str, tuple[str, int, str]] = {}
for _aliases, _canonical, _bits, _fam in (
    (
        ("p256", "p-256", "prime256v1", "secp256r1", "nistp256", "x9-62-prime256v1"),
        "P-256",
        128,
        "EC",
    ),
    (("p384", "p-384", "secp384r1", "nistp384", "prime384v1"), "P-384", 192, "EC"),
    (("p521", "p-521", "secp521r1", "nistp521"), "P-521", 256, "EC"),
    (("p224", "p-224", "secp224r1", "nistp224"), "P-224", 112, "EC"),
    (("secp256k1",), "secp256k1", 128, "EC"),
    (("brainpoolp256r1",), "brainpoolP256r1", 128, "EC"),
    (("brainpoolp384r1",), "brainpoolP384r1", 192, "EC"),
    (("x25519", "curve25519"), "X25519", 128, "ECDH"),
    (("x448", "curve448"), "X448", 224, "ECDH"),
    (("ed25519",), "Ed25519", 128, "EdDSA"),
    (("ed448",), "Ed448", 224, "EdDSA"),
):
    for _alias in _aliases:
        _CURVES[_alias] = (_canonical, _bits, _fam)

_HASH_LEVELS: dict[str, tuple[str, str, int | None, int | None]] = {
    #token: (family, variant, classical collision bits, nist quantum category)
    "md5": ("MD5", "MD5", None, 0),
    "md4": ("MD4", "MD4", None, 0),
    "md2": ("MD4", "MD2", None, 0),
    "sha1": ("SHA-1", "SHA-1", None, 0),
    "sha": ("SHA-1", "SHA-1", None, 0),
    "sha224": ("SHA-2", "SHA-224", 112, None),
    "sha256": ("SHA-2", "SHA-256", 128, 2),
    "sha384": ("SHA-2", "SHA-384", 192, 4),
    "sha512": ("SHA-2", "SHA-512", 256, 4),
    "sha512-256": ("SHA-2", "SHA-512/256", 128, 2),
    "sha3-224": ("SHA-3", "SHA3-224", 112, None),
    "sha3-256": ("SHA-3", "SHA3-256", 128, 2),
    "sha3-384": ("SHA-3", "SHA3-384", 192, 4),
    "sha3-512": ("SHA-3", "SHA3-512", 256, 4),
    "shake128": ("SHA-3", "SHAKE128", 128, 2),
    "shake256": ("SHA-3", "SHAKE256", 256, 4),
    "blake2b": ("BLAKE2", "BLAKE2b", 256, 4),
    "blake2s": ("BLAKE2", "BLAKE2s", 128, 2),
}

_PQC_LEVELS: dict[tuple[str, str], int] = {
    ("ML-KEM", "512"): 1,
    ("ML-KEM", "768"): 3,
    ("ML-KEM", "1024"): 5,
    ("ML-DSA", "44"): 2,
    ("ML-DSA", "65"): 3,
    ("ML-DSA", "87"): 5,
    ("X25519MLKEM768", "768"): 3,
    ("SecP256r1MLKEM768", "768"): 3,
    ("SecP384r1MLKEM1024", "1024"): 5,
}

_MODES = {
    "ecb",
    "cbc",
    "gcm",
    "ctr",
    "cfb",
    "cfb8",
    "ofb",
    "ccm",
    "xts",
    "siv",
    "ocb",
    "wrap",
    "eax",
}


_HYBRIDS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "sntrup761x25519"}


def _ffc_strength(bits: int) -> int:
    """Classical strength of RSA, DH and DSA moduli (SP 800-57 Part 1, table 2)."""
    for limit, strength in ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)):
        if bits >= limit:
            return strength
    return 0


@dataclass(frozen=True, slots=True)
class Algorithm:
    family: Family
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    hash: str | None = None
    variant: str | None = None
    primitive_override: Primitive | None = None

    @property
    def primitive(self) -> Primitive:
        return self.primitive_override or self.family.primitive

    @property
    def name(self) -> str:
        f = self.family.name
        if self.variant and f in {"ML-KEM", "ML-DSA"}:
            return f"{f}-{self.variant}"
        if self.variant and f not in _HYBRIDS:
            return (
                self.variant if self.family.primitive is Primitive.HASH else f"{f}-{self.variant}"
            )
        parts = [f]
        if self.curve:
            parts.append(self.curve)
        if self.key_size and f not in {"3DES", "DES", "ChaCha20-Poly1305"}:
            parts.append(str(self.key_size))
        if self.mode:
            parts.append(self.mode.upper())
        name = "-".join(parts)
        return f"{name} with {self.hash}" if self.hash else name

    @property
    def replacement(self) -> str:
        if self.mode == "ecb" and self.family.primitive is Primitive.BLOCK_CIPHER:
            return _SYM
        if self.hash and _token(self.hash) in {"md5", "md4", "md2", "sha1", "sha"}:
            return _PQ_SIG
        if self.family.threat is Threat.SHOR:
            if self.primitive is Primitive.SIGNATURE:
                return _PQ_SIG
            if self.primitive in {Primitive.PKE, Primitive.KEM, Primitive.KEY_AGREE} and (
                self.primitive_override is not None or self.family.name != "RSA"
            ):
                return _PQ_KEM
        return self.family.replacement

    @property
    def classical_security(self) -> int | None:
        f = self.family.name
        if f in {"RSA", "DH", "DSA"}:
            return None if self.key_size is None else _ffc_strength(self.key_size)
        if self.curve:
            return _CURVES[self.curve.lower()][1] if self.curve.lower() in _CURVES else None
        if f in {"AES", "ChaCha20-Poly1305"}:
            return self.key_size
        if f == "3DES":
            return 112
        if f == "DES":
            return 56
        if self.family.primitive is Primitive.HASH and self.variant:
            return _HASH_LEVELS.get(_token(self.variant), (None, None, None, None))[2]
        return None

    @property
    def nist_quantum_level(self) -> int | None:
        if self.status is QuantumStatus.CLASSICALLY_BROKEN or self.family.threat is Threat.SHOR:
            return 0
        f = self.family.name
        if f in {"AES", "ChaCha20-Poly1305"} and self.key_size:
            return {128: 1, 192: 3, 256: 5}.get(self.key_size)
        if self.family.primitive is Primitive.HASH and self.variant:
            return _HASH_LEVELS.get(_token(self.variant), (None, None, None, None))[3]
        if f == "SLH-DSA" and self.variant:
            size = re.search(r"(128|192|256)", self.variant)
            return {"128": 1, "192": 3, "256": 5}[size.group(1)] if size else None
        if self.variant:
            return _PQC_LEVELS.get((f, self.variant))
        return None

    @property
    def status(self) -> QuantumStatus:
        fam = self.family
        if fam.classically_broken:
            return QuantumStatus.CLASSICALLY_BROKEN
        if fam.min_key_size and self.key_size is not None and self.key_size < fam.min_key_size:
            return QuantumStatus.CLASSICALLY_BROKEN
        if self.hash and _token(self.hash) in {"md5", "md4", "md2", "sha1", "sha"}:
            return QuantumStatus.CLASSICALLY_BROKEN
        if self.mode == "ecb" and fam.primitive is Primitive.BLOCK_CIPHER:
            #ecb leaks plaintext structure whatever the key size
            return QuantumStatus.CLASSICALLY_BROKEN
        if fam.threat is Threat.SHOR:
            return QuantumStatus.QUANTUM_VULNERABLE
        if fam.threat is Threat.NONE:
            return QuantumStatus.QUANTUM_RESISTANT
        if fam.primitive in {Primitive.BLOCK_CIPHER, Primitive.AE, Primitive.STREAM_CIPHER}:
            if self.key_size is None:
                return QuantumStatus.UNKNOWN
            return (
                QuantumStatus.QUANTUM_WEAKENED
                if self.key_size < 192
                else QuantumStatus.QUANTUM_RESISTANT
            )
        return QuantumStatus.QUANTUM_RESISTANT


def _token(text: str) -> str:
    return re.sub(r"[\s_/]+", "-", text.strip().lower()).replace("sha-", "sha")


def family(name: str) -> Family:
    return FAMILIES[name]


def _curve(token: str) -> Algorithm | None:
    hit = _CURVES.get(token)
    if hit is None:
        return None
    canonical, _, fam = hit
    return Algorithm(FAMILIES[fam], curve=canonical)


def _hash(token: str) -> Algorithm | None:
    hit = _HASH_LEVELS.get(token)
    if hit is None:
        return None
    return Algorithm(FAMILIES[hit[0]], variant=hit[1])


def normalize_mode(text: str) -> str | None:
    token = _token(text).split(".")[-1].removeprefix("mode-").removesuffix("()")
    return token if token in _MODES else None


def resolve(raw: str) -> Algorithm | None:
    """Maps an algorithm string as written in code or configuration to an Algorithm."""
    text = raw.strip().strip("\"'`")
    if not text or len(text) > 80:
        return None
    if "/" in text and not re.fullmatch(r"sha-?512/(224|256)", text.lower()):
        return _resolve_transformation(text)
    t = _token(text)
    t = re.sub(r"^(evp-pkey-|nid-|evp-)", "", t)
    t = t.removesuffix("@openssh.com")
    t = t.removesuffix("()").split(".")[-1] if "." in t and not t.startswith("1.") else t
    t = t.removesuffix("()")
    return _resolve_token(t)


def _resolve_transformation(text: str) -> Algorithm | None:
    base, *rest = text.split("/")
    algo = resolve(base)
    if algo is None:
        return None
    mode = normalize_mode(rest[0]) if rest else None
    padding = rest[1] if len(rest) > 1 and rest[1].lower() != "nopadding" else None
    if algo.family.name == "RSA":
        #a cipher transformation means rsa is used for encryption, not signing
        return replace(algo, padding=padding, primitive_override=Primitive.PKE)
    return replace(algo, mode=mode or algo.mode, padding=padding)


def _resolve_token(t: str) -> Algorithm | None:
    if (algo := _hash(t)) is not None:
        return algo
    if (algo := _curve(t)) is not None:
        return algo

    if m := re.fullmatch(r"(.+?)with(rsa|ecdsa|dsa|rsa-?pss|rsassa-pss)(andmgf1|encryption)?", t):
        signer = {"ecdsa": "ECDSA", "dsa": "DSA"}.get(m.group(2), "RSA")
        hashed = _hash(m.group(1))
        return Algorithm(
            FAMILIES[signer],
            hash=hashed.variant if hashed else None,
            primitive_override=Primitive.SIGNATURE,
        )
    if t in {"rsassa-pkcs1-v1-5", "rsassa-pkcs1"}:
        return Algorithm(
            FAMILIES["RSA"], padding="PKCS1v15", primitive_override=Primitive.SIGNATURE
        )
    if t in {"rsassapss", "rsassa-pss", "rsa-pss"}:
        return Algorithm(FAMILIES["RSA"], padding="PSS", primitive_override=Primitive.SIGNATURE)
    if m := re.fullmatch(r"(rsa|ecdsa|dsa)-(?:with-)?(md5|sha1|sha224|sha256|sha384|sha512)", t):
        signer = {"ecdsa": "ECDSA", "dsa": "DSA"}.get(m.group(1), "RSA")
        hashed = _hash(m.group(2))
        return Algorithm(
            FAMILIES[signer],
            hash=hashed.variant if hashed else None,
            primitive_override=Primitive.SIGNATURE,
        )
    if m := re.fullmatch(r"hmac-?(.+)", t):
        hashed = _hash(m.group(1))
        if hashed is None:
            return None
        if hashed.family.name in {"MD5", "MD4"}:
            return Algorithm(FAMILIES[hashed.family.name], variant=hashed.variant)
        return Algorithm(FAMILIES["HMAC"], variant=hashed.variant)
    if t.startswith("pbkdf2"):
        return Algorithm(FAMILIES["PBKDF2"])
    if t == "hkdf":
        return Algorithm(FAMILIES["HKDF"])

    if m := re.fullmatch(r"aes-?(128|192|256)?(?:-(" + "|".join(_MODES) + r")(?:-.*)?)?", t):
        return Algorithm(
            FAMILIES["AES"],
            key_size=int(m.group(1)) if m.group(1) else None,
            mode=m.group(2),
        )
    if re.fullmatch(r"chacha20(-poly1305)?", t):
        return Algorithm(FAMILIES["ChaCha20-Poly1305"], key_size=256)
    if re.fullmatch(r"(des-?ede3?|desede|tripledes|3des|des3)(-.*)?", t):
        return Algorithm(FAMILIES["3DES"], key_size=168)
    if m := re.fullmatch(r"des(?:-(" + "|".join(_MODES) + r"))?", t):
        return Algorithm(FAMILIES["DES"], key_size=56, mode=m.group(1))
    if t in {"rc4", "arcfour", "arc4"}:
        return Algorithm(FAMILIES["RC4"])
    if t in {"rc2", "arc2"}:
        return Algorithm(FAMILIES["RC2"])
    if t in {"blowfish", "bf"} or t.startswith("bf-"):
        return Algorithm(FAMILIES["Blowfish"])

    if m := re.fullmatch(r"(?:rsa|rsassa-pss|rsa-pss|rsa-oaep|rsaes-oaep)(?:-(\d{3,5}))?", t):
        prim = Primitive.SIGNATURE if "pss" in t else (Primitive.PKE if "oaep" in t else None)
        return Algorithm(
            FAMILIES["RSA"],
            key_size=int(m.group(1)) if m.group(1) else None,
            padding="OAEP" if "oaep" in t else ("PSS" if "pss" in t else None),
            primitive_override=prim,
        )
    if t in {"ec", "ecc", "eckey"}:
        return Algorithm(FAMILIES["EC"])
    if t == "ecdsa":
        return Algorithm(FAMILIES["ECDSA"])
    if t in {"ecdh", "ecdhe"}:
        return Algorithm(FAMILIES["ECDH"])
    if t in {"eddsa"}:
        return Algorithm(FAMILIES["EdDSA"])
    if t == "xdh":
        return Algorithm(FAMILIES["ECDH"], curve="X25519")
    if m := re.fullmatch(r"(?:dh|dhe|diffiehellman|diffie-hellman|ffdhe)(\d{4})?", t):
        return Algorithm(FAMILIES["DH"], key_size=int(m.group(1)) if m.group(1) else None)
    if t == "dsa":
        return Algorithm(FAMILIES["DSA"])

    if m := re.fullmatch(r"(?:ml-?kem|kyber)-?(512|768|1024)?", t):
        return Algorithm(FAMILIES["ML-KEM"], variant=m.group(1))
    if m := re.fullmatch(r"ml-?dsa-?(44|65|87)?", t):
        return Algorithm(FAMILIES["ML-DSA"], variant=m.group(1))
    if m := re.fullmatch(r"dilithium-?([235])", t):
        return Algorithm(FAMILIES["ML-DSA"], variant={"2": "44", "3": "65", "5": "87"}[m.group(1)])
    if m := re.fullmatch(r"(?:slh-?dsa|sphincs\+?)(-.*)?", t):
        return Algorithm(FAMILIES["SLH-DSA"], variant=(m.group(1) or "").lstrip("-") or None)
    if re.fullmatch(r"x25519-?mlkem-?768|mlkem-?768-?x25519(-sha256)?", t):
        return Algorithm(FAMILIES["X25519MLKEM768"], variant="768")
    if re.fullmatch(r"secp256r1-?mlkem-?768", t):
        return Algorithm(FAMILIES["SecP256r1MLKEM768"], variant="768")
    if re.fullmatch(r"secp384r1-?mlkem-?1024", t):
        return Algorithm(FAMILIES["SecP384r1MLKEM1024"], variant="1024")
    if re.fullmatch(r"sntrup761-?x25519(-sha512)?", t):
        return Algorithm(FAMILIES["sntrup761x25519"])
    return None
