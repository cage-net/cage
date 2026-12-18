# Cage Wire Flow Trailer Extension (Version 1)

**Version**: Extension to [Cage Wire v1](./cage-wire-rfc.md) (`0x01`)\
**Status**: Draft

---

This extension uses the terminology, normative keywords, and big-endian integers of [Cage Wire v1](./cage-wire-rfc.md). The version byte remains `0x01`.

## 1. Scope

A server can include one sample, the `FlowTrailer`, in the downstream logical `FIN` of a `TCP_CHUNKED` flow. It measures the outer TCP connection from server to client during the flow's sampling window. Control segments and late events from a previous flow may contribute to the sample, so it cannot attribute losses precisely to one flow.

These metrics are independent of DNS and target connection timings in §5.3.1 of the base specification. The extension excludes `TCP_RAW`, `UDP`, and `UDP_MULTI` and adds no messages, round trips, or HTTP fields.

## 2. Capability assignment and per-flow authorization

| Field | Bit | Name | Meaning |
| :--- | :--- | :--- | :--- |
| `CarrierSettings.capabilities` | `0x0004` | `CAP_SERVER_TELEMETRY` | Server advertises support on this carrier |
| `OpenHeader.open_flags` | `0x0002` | `TRAILER` | Client requests telemetry for this flow |
| `OpenResponse.response_flags` | `0x0004` | `TRAILER_ACK` | Server authorizes a downstream trailer for this flow |

1. In `INITIAL_OPEN`, the client may request telemetry directly in the first protected `OpenRequest` without waiting for `CarrierSettings`. On a standby or reused carrier whose settings have been verified, the client may request telemetry only when the server has advertised support. Early-data framing is unchanged.
2. The server MAY set `TRAILER_ACK` only if it advertised support, the client requested `TRAILER` for this flow, and a `TCP_CHUNKED` flow opened successfully. It MUST ignore unknown or inapplicable optional requests without acknowledging them. `OPEN_ERROR` MUST NOT grant authorization. On invalid authorization the client MUST close the carrier with a protocol error.
3. Without authorization, both peers continue the same flow using the base format. Each flow requests and receives authorization independently; authorization from a preceding flow does not carry over. Even with authorization, the server MAY send an empty `FIN`, and the client MUST NOT wait for a sample.

## 3. Payload and metrics

Only a `TCP_CHUNKED` flow with `TRAILER_ACK` in its `OpenResponse` permits telemetry in the server's logical `FIN` control block. Its 0–64 byte body contains zero or more `type(1) || qvarint(value_len) || value(value_len)` entries. Encode the length of the value alone using the shortest RFC 9000 §16 encoding. The body limit leaves at most 62 bytes per value, so every legal length occupies one byte.

| `type` | Metric | Encoding and size | Measurement |
| :--- | :--- | :--- | :--- |
| `0x01` | `s2c_sent_segments_delta` | `u32_be` (4 B) | Increase in segments sent on the server's outer TCP connection during the sampling window |
| `0x02` | `s2c_retrans_segments_delta` | `u32_be` (4 B) | Increase in segments retransmitted on that connection during the same window |
| `0x03` | `s2c_delivery_rate_bytes_per_sec` | `u64_be` (8 B) | Estimated server-to-client delivery rate on the outer connection in bytes per second |
| `0x04` | `s2c_srtt_us` | `u32_be` (4 B) | Server-to-client smoothed RTT on the outer connection in microseconds |
| `0x05` | `sample_flags` | `u8` (1 B) | Bit mask qualifying the sample |

The following encoding and validation rules apply.

1. **Missing values and saturation.** Omit a TLV if the metric is unavailable, was not collected, or exceeds its integer range (e.g., `0x04 s2c_srtt_us` exceeds `u32` microseconds). Only segment counts `0x01` and `0x02` saturate at `0xFFFFFFFF` on overflow. In a `FlowTrailer`, `0xFFFFFFFF` denotes a saturated count and never a missing value.
2. **Types and lengths.** Each type, including an unknown type, may appear at most once per `FlowTrailer`. Known lengths MUST match the table. Skip unknown optional types in `0x01..=0x7f` by their declared lengths. Type `0x00`, unknown critical types in `0x80..=0xff`, duplicates, nonminimal lengths, truncated headers, and overruns invalidate the entire `FIN` with `STATUS_PROTOCOL_ERROR`.
3. **Required flags.** If any of `0x01..=0x04` appears, the sender MUST include `0x05 sample_flags`.
   - Bit 0 (`0x01`) indicates approximate segment deltas.
   - Bit 1 (`0x02`) indicates an application-limited delivery rate.
   - Bit 2 (`0x04`) indicates that the peer may not yet have acknowledged all trailing bytes at the TCP layer.
   - Bit 3 (`0x08`) indicates that concurrent or late events from other flows on the same carrier may fall within the window.
   - Bits 4–7 are reserved. Version 1 senders MUST clear them. Clients MUST ignore unknown set bits.

## 4. Sampling and termination

- The window begins when the flow opens successfully and ends as the server prepares the downstream logical `FIN`. Compute segment deltas from counters on the same outer connection. Omit a delta if either counter reading is missing or the counter decreased. Use delivery rate and RTT estimates available at the cutoff.
- The server MUST end the downstream direction promptly under §6.2.1 of the base specification and MUST NOT wait for the reverse direction to finish, trailing TCP ACKs, sample collection, or a reuse decision. When sampling conditions are not met, individual metrics or the entire sample MAY be omitted. Once downstream has switched to raw mode, the server MUST NOT send a logical `FIN` or append telemetry. Upstream `FIN` is always empty.
- The base block header, direction, and `flags` rules apply. A nonempty payload MUST pass authorization, length, and TLV checks in full. Otherwise close the carrier with a protocol error and do not count the direction as complete. Rejection, abort, `READY`, and `RETIRE` MUST NOT carry telemetry.
- Neither the contents of a valid sample nor its absence may affect the flow outcome, retry eligibility, or carrier reuse. Evaluate a fully delivered `FIN` separately from subsequent reuse control blocks. See §6.2.2 of the base specification for truncation.

## 5. Interoperability cases

| Case | Input | Expected behavior |
| :--- | :--- | :--- |
| FT-01 | First request sets `TRAILER` but server lacks support or declines | Open the same flow normally. Accept only an empty downstream `FIN` |
| FT-02 | `TRAILER_ACK` without request or advertisement, outside chunked mode, or on open failure | Protocol error |
| FT-03 | Authorized, receive `80 40 00 00` or `80 40 00 03 7f 01 00` | Accept empty body. Skip unknown TLV by length. Changing `01` to `02` overruns the body and invalidates the entire `FIN` |
| FT-04 | Authorized, receive `80 40 00 09 01 04 ff ff ff ff 05 01 0d` | Saturated sent count, flags `0x0d`. Reject missing flags or duplicate known types |
| FT-05 | Unauthorized flow on reused carrier receives a nonempty body authorized for the previous flow, or any upstream nonempty body | Protocol error |
| FT-06 | Authorized downstream switches to raw mode and ends with TLS `close_notify` | Neither send nor wait for telemetry. Complete raw shutdown under the base specification |
| FT-07 | Authorized, receive bodies `00 00`, `80 00`, `7f 00 7f 00`, `7f 40 01 00` separately | Reject type zero, unknown critical type, duplicate unknown type, and nonminimal length respectively |

## 6. Security and privacy

Outer TLS protects the payload like any other control block. The receiver MUST enforce the length limit before reading the body. A sample may reveal link conditions, late activity from other flows, and sender load. Local policy may cause the server to withhold authorization or omit the sample.

---

## 7. References

- **[RFC 9000]** Iyengar, J. and M. Thomson, "QUIC: A UDP-Based Multiplexed and Secure Transport", RFC 9000, May 2021.
