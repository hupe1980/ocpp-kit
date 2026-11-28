+++
title = "Documentation"
description = "How ocpp-kit is put together: typed OCPP messages, OCPP-J framing, a sans-I/O protocol engine, Tokio transports for charging stations, CSMS and local controllers."
sort_by = "weight"
template = "section.html"
page_template = "page.html"
+++

`ocpp-kit` implements the Open Charge Point Protocol over JSON/WebSocket — **OCPP 1.6J, 2.0.1
and 2.1** — for charging stations, CSMS backends and local controllers.

Enable `tokio` for transport, `rustls` for TLS, and `station` or `csms` for role-specific services.

| Layer | Module | What it gives you | `no_std` |
|---|---|---|---|
| **0** | `v1_6` · `v2_0_1` · `v2_1` | Typed, validated payloads for all 39 / 64 / 91 actions | ✅ `alloc` |
| **1** | `rpc` | OCPP-J framing with version-exact error codes, plus JWS signed messages | ✅ `alloc` |
| **2** | `engine` | A sans-I/O protocol state machine | ✅ `alloc` |
| **3** | `transport` | Tokio and `rustls`, with an RFC 6455 WebSocket and RFC 7692 compression | – |
| **4** | `station` · `csms` | Opt-in domain building blocks | partial |
| — | `smart_charging` | Charging profiles and composite schedules | ✅ `alloc` |
| — | `standard` | The catalogues that live outside the schemas | ✅ `alloc` |
| — | `metering` | [Signed meter values](@/docs/metering.md): the record a customer may be billed for | ✅ `alloc` |

## Where to start

* **[Getting started](@/docs/getting-started.md)** — a station and a CSMS talking to each other.
* **[Version differences](@/docs/versions.md)** — what actually differs between 1.6, 2.0.1 and
  2.1, and where each difference lives in the code.
* **[Talking to real hardware](@/docs/interop.md)** — the leniency knobs, and why they cost
  nothing when unused.
* **[Signed meter values](@/docs/metering.md)** — the record a customer may actually be
  billed for, and the two shapes its public-key field is sent in.
* **[Testing and conformance](@/docs/testing.md)** — how the crate knows it is right.
* **[Design decisions](@/docs/design.md)** — the trade-offs behind the shape of it, and what
  it deliberately is not.
