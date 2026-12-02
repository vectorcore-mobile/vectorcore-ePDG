# VoWiFi ↔ VoLTE Handover

VectorCore ePDG handles both directions of access-network handover between Wi-Fi (VoWiFi, S2b) and LTE (VoLTE). Each direction is detected and handled independently.

---

## VoWiFi → VoLTE (UE moves from Wi-Fi to LTE)

When a UE moves to LTE, the PGW moves the PDN connection to the 3GPP side and releases it on S2b. It does so with a **Delete Bearer Request** for the default bearer with GTPv2-C Cause = 10 (Access changed from Non-3GPP to 3GPP, TS 29.274 Table 8.4-1), or with a **Delete Session Request** carrying the Indication IE with HI set.

### What the ePDG does

1. **Detects the handover**
   - Delete Bearer Request: `parseDeleteBearerRequest` in `internal/s2b/client.go` reads the Cause IE. Cause 10, or Cause 8 (Reactivation Requested) as a fallback for PGWs that use it, sets `DeleteBearerEvent.IsHandover`.
   - A handover cause on a *dedicated* bearer is remembered in `sess.HandoverComplete`, so a later Delete Bearer Request for the default bearer is still treated as a handover.
   - Delete Session Request: `IsHandover` is the HI flag of the Indication IE (see [HI flag encoding](#hi-flag-encoding)).
2. **Releases the UE's tunnel at once.** `handlePGWDeleteBearer` / `handlePGWDelete` in `cmd/epdg/main.go` call `ReleaseSessionByNetwork` (`internal/ikev2/network_release.go`), which:
   - sends the UE an INFORMATIONAL request with a Delete payload for the IKE SA (TS 24.302 §7.4.3.1). It is sent once and not waited for. If a request of ours (DPD probe, MOBIKE check) is still outstanding, nothing is sent (RFC 7296 §2.3); the UE learns the SA is gone from the INVALID_IKE_SPI answer to its next request;
   - removes the CHILD SA's XFRM states and policies. This runs before the session is removed, because the policy selectors are rebuilt from the session's PAA;
   - removes the IKE SA.
3. **Removes GTP-U and the session.** No Delete Session Request is sent back to the PGW: it has already released the connection.
4. **Ends the SWm session** with STR `Termination-Cause = 7 (DIAMETER_USER_MOVED)` for a handover, `1 (DIAMETER_LOGOUT)` otherwise. On the Delete Bearer path the STR is sent in the background, so the Delete Bearer Response is not held up by the AAA.

The tunnel release follows itskimffs/vectorcore-ePDG commit [2ebeabc](https://github.com/itskimffs/vectorcore-ePDG/commit/2ebeabc), extended here to the handover case. Before, a handover left the IKE SA up until the UE or DPD removed it, and that later teardown could not find the PAA. It left the UE's `/32` XFRM policies in the kernel, so the next handover back to Wi-Fi with the same address failed with `EEXIST` when installing its policies.

### Teardown sequence

```
PGW  →  ePDG  Delete Bearer Request (EBI=5, Cause=10)
ePDG →  UE    INFORMATIONAL request: Delete (IKE SA)       [unless a request is outstanding]
              [XFRM SA + policies removed, IKE SA removed, GTP-U removed, session removed]
ePDG →  PGW   Delete Bearer Response (Cause=16 Request Accepted)
ePDG →  AAA   STR (Termination-Cause=7 DIAMETER_USER_MOVED)
```

### Log indicators

```
"PGW Delete Bearer: handover signal on dedicated bearer"     (handover cause on a dedicated bearer first)
"PGW Delete Bearer default bearer": is_handover=true
"IKE Delete sent to UE": msg_id=<n>
"IKE SA torn down": reason="pgw_delete_default_bearer_handover"
"session cleaned up": reason="pgw_delete_default_bearer_handover"
"PGW Delete Bearer Request handled": ebis=[5], cause=16
"SWm STR sent": cause=7
```

With a request of ours outstanding:
```
"IKE Delete to UE not sent: a request of ours is outstanding": outstanding_msg_id=<n>
```

For a Delete Session Request from the PGW: `"PGW Delete Session": is_handover=<bool>`, then `"IKE SA torn down": reason="pgw_delete_session"`.

---

## VoLTE → VoWiFi (UE moves from LTE to Wi-Fi)

When a UE moves to Wi-Fi it sets up a new IKEv2 tunnel to the ePDG, but asks to **keep its existing PDN connection and IP address** rather than create a new one. The ePDG detects this and asks the PGW to hand the PDN connection over to S2b.

### How the UE signals handover intent

The UE puts its current LTE IP address in the `INTERNAL_IP4_ADDRESS` attribute of the IKE_AUTH CFG_REQUEST (TS 24.302). A non-zero value marks a handover attach; an initial attach sends `0.0.0.0` or an empty attribute.

### What the ePDG does

1. **Logs the UE's configuration request.** Every IKE_AUTH round 1 logs the requested attribute types and lengths, plus any non-zero requested IPv4/IPv6 address. Based on itskimffs/vectorcore-ePDG commit [c5da03b](https://github.com/itskimffs/vectorcore-ePDG/commit/c5da03b).
2. **Detects the handover in IKE_AUTH round 1.** `handleAuthRound1` in `internal/ikev2/auth.go` reads `INTERNAL_IP4_ADDRESS`. A non-zero IPv4 address sets `sa.handoverIP`.
3. **Skips the implicit detach.** A new attach without a handover indication tears down any existing active session for the same IMSI and APN (TS 23.402 §8.2.2). A handover attach does not.
4. **Sets HI in the S2b Create Session Request.** With `sa.handoverIP` set, `CreateSessionRequest.Handover = true`, and the S2b client adds the **Indication IE** (type 77) with **HI set** (see [HI flag encoding](#hi-flag-encoding)). The PGW then hands over the existing PDN connection and assigns the same IP address.
5. **Checks the returned PAA.** If the PGW assigns another address than the UE asked for, a WARN is logged. The session continues with the PGW-assigned address.

### Attach sequence

```
UE   →  ePDG  IKE_AUTH CFG_REQUEST (INTERNAL_IP4_ADDRESS=<LTE IP>)
              [EAP-AKA exchange over SWm]
ePDG →  PGW   Create Session Request (Indication IE: HI=1, PAA 0.0.0.0)
PGW  →  ePDG  Create Session Response (PAA=<same LTE IP>)
ePDG →  UE    IKE_AUTH final (CFG_REPLY: INTERNAL_IP4_ADDRESS=<PAA>)
```

### Log indicators

```
"IKE_AUTH round1: UE configuration payload": attributes_type_len=[1/4 ...], requested_ip4=<LTE IP>
"IKE_AUTH round1: VoLTE→VoWiFi handover detected": requested_paa=<IP>
"S2b Create Session Request sent": handover=true
"IKE_AUTH final: S2b session created": handover=true, paa=<IP>
```

If the PGW returns a different address:
```
"IKE_AUTH final: handover PAA mismatch — PGW assigned different address": requested=<A>, assigned=<B>
```

If `requested_ip4` is `<nil>` on a move from LTE, the UE did not ask for its address to be kept, and the attach is handled as a new PDN connection. Look at `requested_ip6` and the attribute list for what it asked for instead.

---

## HI flag encoding

TS 29.274 §8.12, Figure 8.12-1: the first value octet of the Indication IE (octet 5) is `DAF | DTF | HI | DFI | OI | ISRSI | ISRAI | SGWCI` (bits 8..1), so **HI is octet 5 bit 6 = `0x20`**. The ePDG sends the IE as `4D 00 03 00 20 00 00` (type 77, length 3, instance 0, value `20 00 00`). Received Indication IEs are read the same way.

Before commit `79a99a3` the ePDG sent `0x02` in the third value octet (octet 7 bit 2, ISRAU), so a spec-compliant PGW never saw a handover.

---

## STR Termination-Cause reference

| Scenario | Termination-Cause |
|----------|-------------------|
| UE sends IKE DELETE | 1 (LOGOUT) |
| DPD timeout (silent disconnect) | 1 (LOGOUT) |
| New attach without handover replaces an existing session (implicit detach) | 1 (LOGOUT) |
| PGW Delete Bearer (default bearer), VoWiFi→VoLTE handover | 7 (USER_MOVED) |
| PGW Delete Bearer (default bearer), network-side release | 1 (LOGOUT) |
| PGW Delete Session Request with HI | 7 (USER_MOVED) |
| PGW Delete Session Request without HI | 1 (LOGOUT) |

---

## Verifying a handover

Capture S2b and SWm on the ePDG during the move:

```
tshark -i any -f "port 3868 or udp port 2123" -w /tmp/ho.pcapng
```

- **VoLTE → VoWiFi:** the Create Session Request (message type 32) should carry the Indication IE with HI, and the response (33) the UE's LTE address:
  ```
  tshark -r /tmp/ho.pcapng -Y "gtpv2.message_type in {32 33}" -T fields \
    -e frame.number -e gtpv2.message_type -e gtpv2.hi -e gtpv2.pdn_addr_and_prefix.ipv4 -e gtpv2.cause
  ```
- **VoWiFi → VoLTE:** the PGW should send a Delete Bearer Request (99) with Cause 10, answered by a Delete Bearer Response (100) with Cause 16, followed by an STR with Termination-Cause 7 and the User-Name `<IMSI>@<realm>`:
  ```
  tshark -r /tmp/ho.pcapng -Y "gtpv2.message_type in {99 100} || diameter.cmd.code == 275" -T fields \
    -e frame.number -e ip.src -e gtpv2.message_type -e gtpv2.cause -e diameter.Termination-Cause
  ```
- **XFRM:** after the UE has moved to LTE, `ip xfrm policy` should no longer list a policy for the UE's `/32`.

If the PGW sends nothing to the ePDG when the UE moves to LTE, and a later Delete Session Request from the ePDG is answered with Cause 64 (Context Not Found), the network did not treat the move as a handover. Check that the PGW identity is stored in the HSS for the IMSI and APN (S6b registration from the PGW, MIP6-Agent-Info in the APN configuration).

---

## Known limitations

- **Requested address not sent to the PGW.** The PAA in the Create Session Request is always `0.0.0.0`; the address the UE asked to keep is only used to detect the handover. The PGW is relied on to find the PDN connection from the IMSI and APN.
- **IPv4 only.** Only a non-zero `INTERNAL_IP4_ADDRESS` marks a handover; a UE that asks to keep an IPv6 address (`INTERNAL_IP6_ADDRESS`) is handled as a new attach.
- **Bearer QoS.** The Create Session Request asks for QCI 8 / priority level 10 regardless of the subscribed QoS.
- **Delete Bearer Response.** All EBIs from the request are returned in one Bearer Context, and a Linked EPS Bearer ID in the request is not echoed back as such.
- **Strict peer check.** With `gtp.strict_peer_check`, network-initiated requests are accepted only from the address the Create Session Request was sent to, not from the PGW control-plane address in its F-TEID.

---

## References

- 3GPP TS 23.402 §8.2.2 — implicit detach on a new attach without handover indication
- 3GPP TS 23.402 §8.6 — Handover from untrusted non-3GPP access to 3GPP access
- 3GPP TS 24.302 — UE handover attach (IP address in CFG_REQUEST); §7.4.3.1 network-initiated tunnel release
- 3GPP TS 29.273 §6.2.2.1 — SWm STR/STA, Termination-Cause values
- 3GPP TS 29.274 §8.4 — Cause IE (10: Access changed from Non-3GPP to 3GPP)
- 3GPP TS 29.274 §8.12 — Indication IE (HI: octet 5 bit 6)
- RFC 7296 §1.4.1, §2.3, §3.11 — IKE SA deletion, request window, Delete payload
