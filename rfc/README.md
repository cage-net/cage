# Cage Protocol Specifications

This directory holds the v1 specifications and extensions for Cage's native transport protocols, published in English (`*.md`) and Simplified Chinese (`*.zh-CN.md`) with identical wire formats and test vectors.

| Specification | Editions | Version | Status | Reference Implementation |
| --- | --- | --- | --- | --- |
| [Cage Wire v1](cage-wire-rfc.md) | [English](cage-wire-rfc.md) · [简体中文](cage-wire-rfc.zh-CN.md) | `0x01` | RC1 | [`crates/protocols/cage-wire`](../crates/protocols/cage-wire) ([vectors](../crates/protocols/cage-wire/src/tests.rs)) |
| [Cage Wire Flow Trailer Extension](cage-wire-flow-trailer-rfc.md) | [English](cage-wire-flow-trailer-rfc.md) · [简体中文](cage-wire-flow-trailer-rfc.zh-CN.md) | `0x01` (ext) | Draft | [`crates/protocols/cage-wire/src/flow_trailer.rs`](../crates/protocols/cage-wire/src/flow_trailer.rs) |
| [Cage Cable v1](cage-cable-rfc.md) | [English](cage-cable-rfc.md) · [简体中文](cage-cable-rfc.zh-CN.md) | `0x01` | RC1 | [`crates/protocols/cage-cable`](../crates/protocols/cage-cable) ([vectors](../crates/protocols/cage-cable/tests/vectors.rs)) |

Shared framing primitives, key derivation, target addressing, and status codes live in [`crates/protocols/cage-proto`](../crates/protocols/cage-proto).

## Stability Policy

- **Draft** — The design and wire format may change. Extensions have their own status, independent of the base protocol.
- **Release Candidate (RC)** — The specification is open for technical review and interoperability testing. Changes that break interoperability are limited to security, correctness, or interoperability fixes. Each such change requires a new candidate revision and a documented description of the incompatibility.
- **Frozen** — The wire format, cryptographic constructions, and existing test vectors are fixed. Clarifications, errata, and additional vectors must preserve interoperability. Breaking changes require a new protocol version byte.

RC1 identifies the first candidate revision of each v1 specification. Both protocols retain the version byte `0x01`. The byte alone does not distinguish candidate revisions, so implementers should record the revision used for interoperability tests.
