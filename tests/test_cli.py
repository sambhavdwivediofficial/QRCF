import io
from contextlib import redirect_stdout

from qrcf.cli.main import build_parser


def _run(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    buf = io.StringIO()
    with redirect_stdout(buf):
        args.handler(args)
    return buf.getvalue()


def test_version_command():
    out = _run(["version"])
    assert "qrcf" in out


def test_diagnostics_command():
    out = _run(["diagnostics"])
    assert "Python:" in out


def test_inspect_command():
    out = _run(["inspect"])
    assert "ML-KEM-768" in out


def test_keygen_symmetric_produces_output():
    out = _run(["keygen", "--algorithm", "symmetric"])
    assert len(out.strip()) > 0


def test_encrypt_decrypt_roundtrip():
    key = _run(["keygen", "--algorithm", "symmetric"]).strip()
    blob = _run(["encrypt", "--key", key, "--text", "hello cli"]).strip()
    plaintext = _run(["decrypt", "--key", key, "--blob", blob]).strip()
    assert plaintext == "hello cli"


def test_ml_kem_encapsulate_decapsulate_roundtrip():
    out = _run(["keygen", "--algorithm", "ml-kem-768"])
    lines = out.strip().splitlines()
    public_key = lines[0].split(": ")[1]
    private_key = lines[1].split(": ")[1]

    out2 = _run(
        ["encapsulate", "--algorithm", "ml-kem-768", "--public-key", public_key]
    )
    lines2 = out2.strip().splitlines()
    ciphertext = lines2[0].split(": ")[1]
    shared_secret = lines2[1].split(": ")[1]

    out3 = _run(
        [
            "decapsulate",
            "--algorithm",
            "ml-kem-768",
            "--private-key",
            private_key,
            "--ciphertext",
            ciphertext,
        ]
    )
    recovered_secret = out3.strip().split(": ")[1]
    assert recovered_secret == shared_secret


def test_ml_dsa_sign_verify_roundtrip():
    out = _run(["keygen", "--algorithm", "ml-dsa-65"])
    lines = out.strip().splitlines()
    public_key = lines[0].split(": ")[1]
    private_key = lines[1].split(": ")[1]

    out2 = _run(
        [
            "sign",
            "--algorithm",
            "ml-dsa-65",
            "--private-key",
            private_key,
            "--message",
            "hello cli",
        ]
    )
    signature = out2.strip().split(": ")[1]

    out3 = _run(
        [
            "verify",
            "--algorithm",
            "ml-dsa-65",
            "--public-key",
            public_key,
            "--message",
            "hello cli",
            "--signature",
            signature,
        ]
    )
    assert out3.strip() == "valid: True"


def test_ml_dsa_verify_rejects_tampered_message():
    out = _run(["keygen", "--algorithm", "ml-dsa-65"])
    lines = out.strip().splitlines()
    public_key = lines[0].split(": ")[1]
    private_key = lines[1].split(": ")[1]

    out2 = _run(
        [
            "sign",
            "--algorithm",
            "ml-dsa-65",
            "--private-key",
            private_key,
            "--message",
            "hello cli",
        ]
    )
    signature = out2.strip().split(": ")[1]

    out3 = _run(
        [
            "verify",
            "--algorithm",
            "ml-dsa-65",
            "--public-key",
            public_key,
            "--message",
            "tampered",
            "--signature",
            signature,
        ]
    )
    assert out3.strip() == "valid: False"


def test_analyze_command():
    out = _run(["analyze", "--sample-size", "10000"])
    assert "p-value" in out.lower()


def test_benchmark_command():
    out = _run(["benchmark", "--size", "256", "--iterations", "5"])
    assert "AES-256-GCM" in out
