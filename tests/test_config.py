from __future__ import annotations

import base64
import time
from pathlib import Path

import pytest

from qready.core.fs import SourceFile
from qready.core.models import Category, Finding, Severity
from qready.core.policy import Config
from qready.scanners.base import ScanContext
from qready.scanners.config.parse import (
    ConfigError,
    apache_protocols,
    parse_apache,
    parse_haproxy,
    parse_nginx,
    parse_openssl_cnf,
    parse_ssh,
    version_range,
)
from qready.scanners.config.scanner import ConfigScanner, config_kind
from qready.scanners.config.tls import (
    Setting,
    TlsSettings,
    expand_ciphers,
    split_groups,
    verdicts,
    weak_tokens,
)
from qready.scanners.k8s import KubernetesSecretScanner, secret_values
from tests.conftest import NOW

FIXTURES = Path(__file__).parent / "fixtures" / "config"
CTX = ScanContext(policy=Config().policy, now=NOW)


def scan(name: str, text: str | None = None, scanner: object = None) -> list[Finding]:
    data = (FIXTURES / name).read_bytes() if text is None else text.encode()
    source = SourceFile(rel=name, path=FIXTURES / name, size=len(data))
    chosen = scanner or ConfigScanner()
    assert chosen.wants(source, data)  # type: ignore[attr-defined]
    return list(chosen.scan(source, data, CTX))  # type: ignore[attr-defined]


def summary(findings: list[Finding]) -> set[tuple[int | None, str, str]]:
    return {(f.location.line, f.rule_id, f.category.value) for f in findings}


def test_nginx_fixture() -> None:
    assert summary(scan("nginx.conf")) == {
        (3, "tls-config-protocol", "QR001"),
        (3, "tls-config-protocol", "QR002"),
        (4, "tls-config-cipher", "QR002"),
        (6, "tls-config-groups", "QR004"),
        (17, "tls-config-groups", "QR100"),
    }


def test_apache_fixture() -> None:
    found = scan("apache-ssl.conf")
    assert summary(found) == {
        (1, "tls-config-protocol", "QR001"),
        (2, "tls-config-cipher", "QR001"),
        (2, "tls-config-cipher", "QR002"),
        (1, "tls-config-groups", "QR004"),
        (10, "tls-config-groups", "QR002"),
    }
    assert any("3DES" in f.reason for f in found)


def test_haproxy_fixture() -> None:
    assert summary(scan("haproxy.cfg")) == {
        (2, "tls-config-cipher", "QR002"),
        (3, "tls-config-groups", "QR100"),
        (7, "tls-config-protocol", "QR001"),
    }


def test_openssl_fixture() -> None:
    found = scan("openssl.cnf")
    assert summary(found) == {
        (11, "tls-config-cipher", "QR002"),
        (12, "tls-config-groups", "QR002"),
    }
    assert all("[system_default_sect]" in f.reason for f in found)


def test_sshd_fixture() -> None:
    found = scan("sshd_config")
    assert summary(found) == {
        (3, "ssh-config-kex-weak", "QR001"),
        (3, "ssh-config-kex", "QR100"),
        (4, "ssh-config-signature", "QR001"),
        (4, "ssh-config-signature", "QR003"),
        (5, "ssh-config-cipher", "QR001"),
        (6, "ssh-config-mac", "QR001"),
    }
    kex = next(f for f in found if f.rule_id == "ssh-config-kex")
    assert "curve25519-sha256 comes first" in kex.reason
    assert all(f.reason.startswith("ssh server") for f in found)


def test_ssh_client_edits() -> None:
    found = scan("ssh_config")
    assert summary(found) == {(3, "ssh-config-signature", "QR001")}
    assert found[0].reason.startswith("ssh client")


def test_sshd_without_kex_gets_a_default_note() -> None:
    found = scan("sshd_config", "Port 22\nHostKeyAlgorithms ssh-ed25519\n")
    kex = [f for f in found if f.rule_id == "ssh-config-kex"]
    assert len(kex) == 1
    assert kex[0].severity is Severity.LOW
    assert "10.0 and later" in kex[0].reason


def test_sshd_classical_only() -> None:
    found = scan("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
    kex = next(f for f in found if f.rule_id == "ssh-config-kex")
    assert kex.category is Category.QUANTUM_KEY_ESTABLISHMENT
    assert kex.algorithm is not None
    assert kex.algorithm.name == "ECDH-X25519"


def test_finding_ids_do_not_depend_on_lines() -> None:
    a = scan("sshd_config", "KexAlgorithms curve25519-sha256\n")
    b = scan("sshd_config", "# moved\n\nKexAlgorithms curve25519-sha256\n")
    assert [f.id for f in a] == [f.id for f in b]


@pytest.mark.parametrize(
    ("rel", "data", "kind"),
    [
        ("etc/nginx/nginx.conf", b"events {}\nhttp { ssl_protocols TLSv1.3; }", "nginx"),
        ("conf.d/site.conf", b"server {\n  ssl_certificate x;\n}", "nginx"),
        ("sites/ssl.conf", b"<VirtualHost *:443>\nSSLEngine on\n", "apache"),
        ("haproxy.cfg", b"global\n", "haproxy"),
        ("lb/edge.cfg", b"frontend f\n  bind :443 ssl crt x\n", "haproxy"),
        ("openssl.cnf", b"", "openssl"),
        ("tls/custom.cnf", b"[s]\nMinProtocol = TLSv1.2\n", "openssl"),
        ("etc/ssh/sshd_config", b"", "ssh"),
        ("etc/ssh/sshd_config.d/50-local.conf", b"", "ssh"),
        ("app/settings.conf", b"key = value\n", None),
        ("notes.txt", b"ssl_protocols TLSv1;", None),
        ("setup.cfg", b"[metadata]\nname = x\n", None),
    ],
)
def test_config_kind(rel: str, data: bytes, kind: str | None) -> None:
    assert config_kind(SourceFile(rel=rel, path=Path(rel), size=len(data)), data) == kind


def test_nginx_tokenizer_edge_cases() -> None:
    text = """
    # ssl_protocols TLSv1; in a comment
    server {
        listen [::]:443 ssl http2;
        ssl_ciphers "ECDHE-RSA-AES256-GCM-SHA384:RC4-SHA"; # trailing comment
        ssl_ecdh_curve 'X25519MLKEM768:X25519';
        include snippets/ssl-params.conf;
        location / { return 200 "a;b{c}"; }
    }
    """
    (block,) = parse_nginx(text)
    assert block.ciphers is not None
    assert block.ciphers.value == "ECDHE-RSA-AES256-GCM-SHA384:RC4-SHA"
    assert block.groups is not None
    assert block.groups.value == "X25519MLKEM768:X25519"
    assert block.protocols is None


def test_nginx_plain_http_is_ignored() -> None:
    assert parse_nginx("server { listen 80; server_name a; }") == []


def test_nginx_limits() -> None:
    with pytest.raises(ConfigError, match="nested"):
        parse_nginx("a {" * 40)
    with pytest.raises(ConfigError, match="too many"):
        parse_nginx("x;" * 20001)


def test_malformed_config_is_reported_not_raised_silently() -> None:
    scanner = ConfigScanner()
    data = b"ssl_protocols TLSv1.2;\n" + b"server {" * 40
    source = SourceFile(rel="nginx.conf", path=Path("nginx.conf"), size=len(data))
    with pytest.raises(ValueError, match="nginx configuration"):
        list(scanner.scan(source, data, CTX))


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["all"], {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}),
        (["all", "-TLSv1", "-TLSv1.1"], {"TLSv1.2", "TLSv1.3"}),
        (["-all", "+TLSv1.2"], {"TLSv1.2"}),
        (["TLSv1.2"], {"TLSv1.2"}),
        (["TLSv1.2", "TLSv1.3"], {"TLSv1.3"}),
        (["TLSv1.3", "TLSv1"], {"TLSv1"}),
        (["+TLSv1.2", "+TLSv1.3"], {"TLSv1.2", "TLSv1.3"}),
    ],
)
def test_apache_protocols(args: list[str], expected: set[str]) -> None:
    assert apache_protocols(args, 1)[0] == expected


def test_apache_continuation_and_quotes() -> None:
    text = 'SSLEngine on\nSSLCipherSuite "ECDHE-RSA-AES256-GCM-SHA384:\\\nAES128-SHA"\n'
    (block,) = parse_apache(text)
    assert block.ciphers is not None
    assert "AES128-SHA" in block.ciphers.value


def test_haproxy_version_flags() -> None:
    (block,) = parse_haproxy("global\n    ssl-default-bind-options no-tlsv13 ssl-min-ver TLSv1.2\n")
    assert block.protocols is not None
    assert block.protocols[0] == {"TLSv1.2"}
    (forced,) = parse_haproxy("frontend f\n  bind :443 ssl crt x force-tlsv12\n")
    assert forced.protocols is not None
    assert forced.protocols[0] == {"TLSv1.2"}


def test_openssl_sections_and_range() -> None:
    blocks = parse_openssl_cnf("[a]\nMaxProtocol = TLSv1.2\n[b]\nGroups = X25519\n[c]\nx = 1\n")
    assert [b.label for b in blocks] == ["[a]", "[b]"]
    assert version_range("TLSv1", "TLSv1.1") == {"TLSv1", "TLSv1.1"}


def test_ssh_parser_forms() -> None:
    statements = parse_ssh("KexAlgorithms=a,b\n  ciphers  x # c\nPort 22\n")
    assert [s.words for s in statements] == [("kexalgorithms", "a,b"), ("ciphers", "x")]


def test_split_groups_syntax() -> None:
    assert split_groups("?X25519MLKEM768:*X25519/secp256r1:-ffdhe2048") == [
        "X25519MLKEM768",
        "X25519",
        "secp256r1",
    ]


@pytest.mark.parametrize(
    ("cipher_string", "weak"),
    [
        ("HIGH:!aNULL:!MD5", []),
        ("RC4-SHA:DES-CBC3-SHA", ["RC4", "3DES"]),
        ("DES-CBC-SHA", ["DES"]),
        ("!RC4:-3DES:@STRENGTH", []),
        ("ALL:eNULL", ["no encryption (NULL)"]),
        ("EXP-RC4-MD5", ["RC4", "export-grade", "MD5 or RC2"]),
        ("ADH-AES256-SHA", ["anonymous key exchange (aNULL)"]),
    ],
)
def test_weak_tokens(cipher_string: str, weak: list[str]) -> None:
    assert weak_tokens(cipher_string) == weak


def test_expand_ciphers() -> None:
    suites = expand_ciphers("ECDHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384")
    assert suites is not None
    assert {kea for _, kea, _, _ in suites} == {"kx-ecdhe", "kx-rsa"}
    assert expand_ciphers("NO-SUCH-CIPHER") is None


def test_unknown_cipher_string_and_groups() -> None:
    settings = TlsSettings(
        "x", ciphers=Setting("NO-SUCH-CIPHER", 2), groups=Setting("foo:bar", 3)
    )
    found = {(v.rule, v.category) for v in verdicts(settings)}
    assert found == {
        ("tls-config-cipher", Category.QUANTUM_UNSPECIFIED),
        ("tls-config-groups", Category.QUANTUM_UNSPECIFIED),
    }


def test_tls13_only_server_has_no_protocol_finding() -> None:
    settings = TlsSettings("x", protocols=({"TLSv1.3"}, 1), groups=Setting("X25519MLKEM768", 2))
    assert [(v.rule, v.category) for v in verdicts(settings)] == [
        ("tls-config-groups", Category.INVENTORY)
    ]


K8S = Path(__file__).parent / "fixtures" / "k8s"


def scan_k8s(text: str, rel: str = "secret.yaml") -> list[Finding]:
    data = text.encode()
    source = SourceFile(rel=rel, path=Path(rel), size=len(data))
    scanner = KubernetesSecretScanner()
    if not scanner.wants(source, data):
        return []
    return list(scanner.scan(source, data, CTX))


def test_k8s_fixture() -> None:
    found = scan_k8s((K8S / "web-tls.yaml").read_text(), "web-tls.yaml")
    assert {(f.location.path, f.category.value) for f in found} == {
        ("web-tls.yaml#shop/web-tls/tls.crt", "QR003"),
        ("web-tls.yaml#shop/web-tls/tls.key", "QR006"),
    }


def _pem_cert() -> str:
    return (Path(__file__).parent / "fixtures" / "certs" / "legacy-sha1.crt").read_text()


def test_k8s_list_wrapped_base64_and_bad_values() -> None:
    pem = _pem_cert().encode()
    wrapped = base64.encodebytes(pem).decode()
    indented = "".join("        " + line + "\n" for line in wrapped.splitlines())
    text = f"""
kind: List
items:
  - kind: Secret
    metadata: {{name: a}}
    data:
      ca.crt: |
{indented}
  - kind: Secret
    metadata: {{name: b}}
    data:
      tls.crt: "not base64!"
      certificate: {base64.b64encode(pem).decode()}
      readme: {base64.b64encode(b"hello").decode()}
      nested.crt: [1, 2]
  - "just a string"
"""
    found = scan_k8s(text)
    assert [f.location.path for f in found] == [
        "secret.yaml#default/a/ca.crt",
        "secret.yaml#default/b/certificate",
    ]
    assert {f.scanner for f in found} == {"k8s"}
    assert found[0].category is Category.CLASSICALLY_BROKEN


def test_k8s_string_data_is_left_to_the_certificate_scanner() -> None:
    assert list(secret_values({"stringData": {"tls.crt": _pem_cert()}})) == []


@pytest.mark.parametrize(
    "text",
    [
        "kind: Secret\ndata:\n  tls.crt: {{ .Values.cert }}\n",
        "kind: Secret\ndata: [unclosed\n",
        "- Secret\n- 1\n",
        "kind: Secret\n",
    ],
)
def test_k8s_ignores_templates_and_junk(text: str) -> None:
    assert scan_k8s(text) == []


def test_k8s_alias_bomb_is_cheap() -> None:
    lines = ["kind: Secret", "a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 12):
        prev = f"*a{i - 1}"
        lines.append(f"a{i}: &a{i} [{', '.join([prev] * 9)}]")
    start = time.monotonic()
    assert scan_k8s("\n".join(lines) + "\n") == []
    assert time.monotonic() - start < 2


def test_secret_values_size_cap() -> None:
    big = base64.b64encode(b"x" * (1024 * 1024 + 1)).decode()
    assert list(secret_values({"data": {"tls.crt": big}})) == []


def test_nginx_http_level_settings_without_servers() -> None:
    text = """
    http {
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers on;
        include /etc/nginx/sites-enabled/*;
    }
    """
    (block,) = parse_nginx(text)
    assert block.label == "http"
    found = scan("nginx.conf", text)
    assert summary(found) == {
        (3, "tls-config-protocol", "QR001"),
        (2, "tls-config-groups", "QR004"),
    }


def test_nginx_site_without_extension_is_detected() -> None:
    data = b"server {\n  listen 443 ssl;\n  ssl_certificate /x.crt;\n}\n"
    source = SourceFile(rel="etc/nginx/sites-enabled/default", path=Path("x"), size=len(data))
    assert config_kind(source, data) == "nginx"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[s]\nMaxProtocol = TLSv1.2\n", {"TLSv1.2"}),
        ("[s]\nMinProtocol = TLSv1.3\n", {"TLSv1.3"}),
        ("[s]\nMinProtocol = DTLSv1.2\nGroups = X25519\n", None),
        ("[s]\nMinProtocol = None\nGroups = X25519\n", None),
    ],
)
def test_openssl_protocol_bounds(text: str, expected: set[str] | None) -> None:
    (block,) = parse_openssl_cnf(text)
    assert (block.protocols[0] if block.protocols else None) == expected


def test_nginx_conf_command_narrows_protocols() -> None:
    text = """
    server {
        listen 443 ssl;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_conf_command MaxProtocol TLSv1.2;
    }
    """
    (block,) = parse_nginx(text)
    assert block.protocols is not None
    assert block.protocols[0] == {"TLSv1.1", "TLSv1.2"}


def test_weak_tokens_follow_exclusions() -> None:
    assert weak_tokens("HIGH:RC4:!RC4") == []
    assert weak_tokens("RC4:-RC4:RC4") == ["RC4"]
    assert weak_tokens("!RC4:RC4-SHA") == []
    assert weak_tokens("NULL-SHA256") == ["no encryption (NULL)"]


def test_expansion_finds_anonymous_and_null_suites() -> None:
    settings = TlsSettings("x", ciphers=Setting("ALL:eNULL", 1))
    labels = {v.extra.get("weakness") for v in verdicts(settings)}
    assert {"anonymous key exchange (aNULL)", "no encryption (NULL)"} <= labels


def test_old_openssl_3des_warning() -> None:
    def weak(value: str) -> set[str | None]:
        settings = TlsSettings("x", ciphers=Setting(value, 1))
        return {v.extra.get("weakness") for v in verdicts(settings)}

    assert "3DES on old OpenSSL" in weak("HIGH:MEDIUM:!aNULL")
    assert "3DES on old OpenSSL" not in weak("HIGH:MEDIUM:!3DES:!aNULL")
    assert "3DES on old OpenSSL" not in weak("HIGH:!aNULL")


def test_cipher_string_oddities() -> None:
    for value in ("HIGH\x00RC4", "A" * 5000):
        kinds = {v.category for v in verdicts(TlsSettings("x", ciphers=Setting(value, 1)))}
        assert kinds
    assert expand_ciphers("A" * 5000) is None


def test_tls13_only_skips_cipher_list() -> None:
    settings = TlsSettings(
        "x",
        protocols=({"TLSv1.3"}, 1),
        ciphers=Setting("ALL", 2),
        groups=Setting("X25519MLKEM768", 3),
    )
    assert {v.rule for v in verdicts(settings)} == {"tls-config-groups"}


def test_apache_vhost_ids_are_distinct_and_stable() -> None:
    def vhost(name: str) -> str:
        return (
            f"<VirtualHost *:443>\nServerName {name}\nSSLEngine on\n"
            "SSLOpenSSLConfCmd Groups X25519\n</VirtualHost>\n"
        )

    one = scan("site.conf", vhost("a.test") + vhost("b.test"))
    two = scan("site.conf", vhost("b.test") + vhost("a.test"))
    assert len({f.id for f in one}) == len(one) == 2
    assert {f.id for f in one} == {f.id for f in two}


def test_nginx_unnamed_servers_use_the_certificate() -> None:
    text = (
        "server { listen 443 ssl; ssl_certificate /a.crt; ssl_ecdh_curve X25519; }\n"
        "server { listen 443 ssl; ssl_certificate /b.crt; ssl_ecdh_curve X25519; }\n"
    )
    assert [b.label for b in parse_nginx(text)] == ["server with /a.crt", "server with /b.crt"]


def test_sshd_first_value_wins_and_quotes() -> None:
    text = (
        "KexAlgorithms mlkem768x25519-sha256\n"
        "KexAlgorithms diffie-hellman-group1-sha1\n"
        "Match User legacy\n"
        '  KexAlgorithms "curve25519-sha256,diffie-hellman-group1-sha1"\n'
    )
    found = scan("sshd_config", text)
    assert summary(found) == {
        (1, "ssh-config-kex", "QR100"),
        (4, "ssh-config-kex-weak", "QR001"),
        (4, "ssh-config-kex", "QR002"),
    }


def test_bom_and_line_numbers() -> None:
    found = scan("sshd_config", "\ufeffKexAlgorithms diffie-hellman-group1-sha1\n")
    assert any(f.rule_id == "ssh-config-kex-weak" and f.location.line == 1 for f in found)
    text = 'server {\n listen 443 ssl;\n ssl_ciphers "HIGH:\\\n!aNULL";\n ssl_protocols TLSv1;\n}\n'
    (block,) = parse_nginx(text)
    assert block.protocols is not None
    assert block.protocols[1] == 5


@pytest.mark.parametrize("name", ["ML-KEM-768", "mlkem_1024", "P-384", "X25519MLKEM768"])
def test_group_name_spellings(name: str) -> None:
    settings = TlsSettings("x", groups=Setting(name, 1))
    expected = {Category.INVENTORY, Category.QUANTUM_KEY_ESTABLISHMENT}
    assert verdicts(settings)[0].category in expected
