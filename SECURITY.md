# Security Policy

QRCF implements every cryptographic primitive it uses — including standardized
algorithms such as AES-256-GCM, ChaCha20-Poly1305, ML-KEM and ML-DSA — from
public specifications, without a third-party cryptographic library.

This means none of QRCF's primitives, standardized or original, have had the
years of independent cryptanalysis, side-channel hardening and real-world
exposure that mainstream libraries have. Treat every component in this
repository as experimental and unsuitable for protecting real data until it
has been independently reviewed.

## Reporting a Vulnerability

If you discover a security issue, please open a private report via GitHub
Security Advisories rather than a public issue.
