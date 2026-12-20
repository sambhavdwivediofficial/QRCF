# QRCF — Quantum-Resilient Cryptographic Framework

**QRCF** is a research-oriented cryptographic framework, built from first
principles, for designing, implementing, evaluating and benchmarking
next-generation encryption technologies that aim to resist both classical and
quantum adversaries.

## Status

This project is in **active research and development**.

**Zero external cryptographic dependencies.** Every cryptographic primitive in
this framework — symmetric ciphers, the Keccak/SHA-3 permutation, post-quantum
key establishment, digital signatures, and the original experimental
construction — is implemented in this repository from public specifications,
without relying on any third-party cryptographic library. General-purpose
engineering tooling (CLI framework, test runner, build system) is used
normally; only cryptographic logic is original to this repository. The one
deliberate exception is the collection of raw entropy, which is always sourced
from the operating system's secure random interface rather than a custom
random-number generator.

No claim of "unbreakable" or "quantum-proof" is made anywhere in this
project. Cryptographic security is never an absolute mathematical guarantee
— it rests on problems currently believed to be hard, which could be
undermined by new mathematics, new algorithms (classical or quantum), or
implementation flaws. QRCF's components are designed and tested against the
best current understanding of classical and quantum cryptanalysis, and are
labeled experimental until independently reviewed.

## What QRCF Provides

- Original implementations of standardized symmetric encryption: AES-256-GCM,
  ChaCha20-Poly1305
- Original implementation of standardized post-quantum key establishment:
  ML-KEM (with hybrid classical/PQ modes)
- Original implementation of standardized post-quantum digital signatures:
  ML-DSA
- Secure key management, derivation and password-based protection
- Text and file encryption with authenticated integrity and tamper detection
- An original, fully experimental post-quantum construction, developed and
  evaluated as a research artifact
- A security-analysis suite (statistical, differential, brute-force,
  side-channel risk, classical/quantum complexity)
- Reproducible benchmarking across all primitives
- A professional CLI for every operation above

## Architecture

QRCF is implemented in Python (research, prototyping, orchestration, CLI,
testing) and Rust (performance-critical and memory-safe cryptographic
internals), connected through a Python/Rust interop layer.

## Documentation

Full documentation lives in [`docs/`](docs/).

## Security

See [`SECURITY.md`](SECURITY.md) for the project's security policy and
responsible-disclosure process.

## License

Released under the [`MIT License`](LICENSE).
