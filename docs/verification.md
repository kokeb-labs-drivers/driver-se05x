# Verification

**Requirements traced to host tests; not verified on hardware; not certified.**

Each requirement of this component, and the host tests that verify it. This page shows the links
only. The results are in the `traceability` artifact of each CI run, read from that run.

This page is generated from `docs/requirements.yml` and the tags in the tests; do not edit it.

| Count | |
| --- | --- |
| Requirements | 25 |
| Approved by a person | 0 of 25 |
| Safety requirements | 21 |
| With at least one linked test | 25 |
| Verified on hardware | 0 of 25 (not run) |

A link is a claim that the test proves the requirement; a reviewer decides whether it does. The host
tests run against a model written from the datasheet, so a pass says nothing about a real chip.

## Matrix

| Requirement | Linked tests | Hardware |
| --- | --- | --- |
| [REQ-SE05X-001](#req-se05x-001) | 4 | not run |
| [REQ-SE05X-002](#req-se05x-002) | 6 | not run |
| [REQ-SE05X-003](#req-se05x-003) | 9 | not run |
| [REQ-SE05X-004](#req-se05x-004) | 5 | not run |
| [REQ-SE05X-005](#req-se05x-005) | 10 | not run |
| [REQ-SE05X-006](#req-se05x-006) | 3 | not run |
| [REQ-SE05X-007](#req-se05x-007) | 9 | not run |
| [REQ-SE05X-008](#req-se05x-008) | 20 | not run |
| [REQ-SE05X-009](#req-se05x-009) | 3 | not run |
| [REQ-SE05X-010](#req-se05x-010) | 8 | not run |
| [REQ-SE05X-011](#req-se05x-011) | 11 | not run |
| [REQ-SE05X-012](#req-se05x-012) | 3 | not run |
| [REQ-SE05X-013](#req-se05x-013) | 5 | not run |
| [REQ-SE05X-014](#req-se05x-014) | 5 | not run |
| [REQ-SE05X-015](#req-se05x-015) | 6 | not run |
| [REQ-SE05X-016](#req-se05x-016) | 4 | not run |
| [REQ-SE05X-017](#req-se05x-017) | 3 | not run |
| [REQ-SE05X-018](#req-se05x-018) | 6 | not run |
| [REQ-SE05X-019](#req-se05x-019) | 3 | not run |
| [REQ-SE05X-020](#req-se05x-020) | 6 | not run |
| [REQ-SE05X-021](#req-se05x-021) | 12 | not run |
| [REQ-SE05X-022](#req-se05x-022) | 13 | not run |
| [REQ-SE05X-023](#req-se05x-023) | 4 | not run |
| [REQ-SE05X-024](#req-se05x-024) | 13 | not run |
| [REQ-SE05X-025](#req-se05x-025) | 3 | not run |

## Start and recovery

### REQ-SE05X-001

Before `Open()` succeeds and after `Close()`, every call that needs the chip returns `NotInitialized` and sends
nothing.

- **Status:** proposed, version 1
- **Source:** Design decision (Kokeb Labs driver standard)

Tests:

- Before Open and after Close every command call returns NotInitialized, silently (`tests/test_t1_link.cpp`)
- Device: Close ends the link from every state and the device can open again (`tests/test_device_open.cpp`)
- Device: nothing is sent before Open, and every call refuses with NotInitialized (`tests/test_device_open.cpp`)
- Facade: a closed device refuses every call and sends nothing (`tests/test_hrot_keys.cpp`)

### REQ-SE05X-002

`Open()` refuses an invalid configuration before any bus access, and leaves the device closed when the chip is
absent, has no IoT applet, or reports an applet and a card identification that do not belong together.

- **Status:** proposed, version 1
- **Source:** AN12436 Table 2 and AN12973 Table 4 (OEF ids); AN12543 4.20.1; design decision
- **Safety requirement.** If it fails: Keys are used in a chip that is not the one the driver was written for.
- **Code:** `src/se05x_device_core.ipp`

Tests:

- Derive refuses an unknown applet, a wrong ext length and a contradicting OEF id (`tests/test_gate.cpp`)
- Device: an OEF id of another generation is DeviceIdMismatch and the link is closed (`tests/test_device_open.cpp`)
- Device: an invalid configuration is refused before any I/O (`tests/test_device_open.cpp`)
- Device: no IoT applet answering the select is Counterfeit (`tests/test_device_open.cpp`)
- Open with a bad configuration or a failing bus port sends nothing (`tests/test_t1_link.cpp`)
- With nobody on the bus the Device stays closed and refuses commands (`tests/test_contract.cpp`)

### REQ-SE05X-003

Every wait and every retry ends: at the command's timeout, at `frame_retries`, or at `wtx_limit`, whatever the chip
sends.

- **Status:** proposed, version 1
- **Source:** UM11225 (WTX, BWT); design decision (limits)

Tests:

- A chip that never answers the handshake: Timeout, closed, bounded (`tests/test_t1_link.cpp`)
- No block wait runs past the command deadline (`tests/test_t1_faults.cpp`)
- No chip at the address: Nack within the budget; a frozen clock still ends (`tests/test_t1_link.cpp`)
- One WTX grants at most 30 s, and the WTX of one command at most 180 s in all (`tests/test_t1_link.cpp`)
- Retry budget: frame\_retries NAKs are sent, one more error climbs to RESYNC (`tests/test_t1_faults.cpp`)
- Sweep: a bus that sticks for good at any frame ends in an error, never in a hang (`tests/device_fault_sweeps.cpp`)
- Sweep: whichever frame is damaged or lost, the device works again after Close (`tests/device_fault_sweeps.cpp`)
- The WTX limit bounds a WTX storm (`tests/test_t1_link.cpp`)
- WTX budget: over wtx\_limit is Timeout, and the next command resynchronises first (`tests/test_t1_link.cpp`)

### REQ-SE05X-004

Status word 0x66A6 (throughput limit) resets the chip once and returns `ThroughputLimited`. The command is not sent
again.

- **Status:** proposed, version 1
- **Source:** AN13030 2.12, p. 10 (SW 66A6); S-17
- **Safety requirement.** If it fails: A command that may already have run is run twice, or the chip is driven
  deeper into its limit.
- **Code:** `src/se05x_device_core.ipp`

Tests:

- Recovery: 0x66A6 to the select after the reset leaves NeedsReopen, no second reset
  (`tests/test_device_recovery.cpp`)
- Recovery: SW 0x66A6 resets the chip once, reselects, drops the session, no repeat
  (`tests/test_device_recovery.cpp`)
- Recovery: in the GP flavour the 0x66A6 reset goes through the reset port (`tests/test_device_recovery.cpp`)
- Sweep: the throughput limit at any APDU is reported, and the device works again (`tests/device_fault_sweeps.cpp`)
- Throughput limit, NXP flavour: SW 0x66A6 passes through, the chip reset rung clears it
  (`tests/test_t1_faults.cpp`)

## Commands and answers

### REQ-SE05X-005

A command the chip, its applet version, its lock state or its enabled features do not allow is refused before
anything is sent.

- **Status:** proposed, version 1
- **Source:** AN12543 and AN12413 (commands and AppletConfig); AN12436 Table 2; AN12543 3.13.2

Tests:

- Applet 7.x needs the extended feature bit as well as AppletConfig (`tests/test_gate.cpp`)
- Check: held commands, a locked applet, a required platform SCP, non-commands (`tests/test_gate.cpp`)
- CurveAllowed and SymmKeyAllowed follow the features (`tests/test_gate.cpp`)
- Device: Open on SE052F reads a 4-byte free memory and refuses EdDSA before sending (`tests/test_device_open.cpp`)
- Device: the curve gate refuses a curve the chip lacks before sending (`tests/test_device_open.cpp`)
- Limits: on applet 7.x an operation needs both its config bit and its feature bit (`tests/test_limits.cpp`)
- One algorithm in AppletConfig opens its own commands and no other (`tests/test_gate.cpp`)
- Recovery: the lifecycle state read at Open gates commands while locked (`tests/test_device_recovery.cpp`)
- SE050A (3.x ECC): EdDSA, ECDAA, X25519, the ECKA key; no RSA, AEAD or DESFire (`tests/test_gate.cpp`)
- SE052F: no EdDSA, Montgomery, DES, ECDAA or DESFire whatever AppletConfig says (`tests/test_gate.cpp`)

### REQ-SE05X-006

Each command has the bytes the applet specification and NXP's own middleware give for the same arguments.

- **Status:** proposed, version 1
- **Source:** AN12543 chapter 4; AN12413 chapter 4; recorded middleware output (tests/vectors)

Tests:

- Applet 3.x: every recorded command, header and body byte for byte (`tests/test_apdu_oracle_vectors.cpp`)
- Applet 7.2: every recorded command, header and body byte for byte (`tests/test_apdu_oracle_vectors.cpp`)
- Every middleware builder: same header, the codec's tags in the middleware's order (`tests/test_apdu_oracle.cpp`)

### REQ-SE05X-007

A T=1 block that is damaged, cut short, from another address or out of sequence is never used as an answer.

- **Status:** proposed, version 1
- **Source:** UM11225; GPC_SPE_172
- **Safety requirement.** If it fails: A corrupted answer is used as a key, a counter or a result.
- **Code:** `src/se05x_t1.ipp`

Tests:

- A block longer than the host's IFS is refused, as GPC\_SPE\_172 section 4.2.3 says (`tests/test_t1_faults.cpp`)
- A block with a wrong NAD under a valid CRC is refused and asked for again (`tests/test_t1_faults.cpp`)
- A read that returns fewer bytes than asked is a frame error, not data (`tests/test_t1_faults.cpp`)
- A repeated chained block (a lost acknowledgement) is not taken twice (`tests/test_t1_faults.cpp`)
- A reserved PCB bit with a valid CRC is refused and the block asked for again (`tests/test_t1_faults.cpp`)
- A valid block of the wrong kind in place of any frame never becomes an answer (`tests/test_t1_faults.cpp`)
- One fault on any frame of a chained exchange is mended by the retries (`tests/test_t1_faults.cpp`)
- Random faults over many commands keep every invariant (`tests/test_t1_faults.cpp`)
- fuzz\_t1\_frame\_corpus (`tests/fuzz/fuzz_t1_frame.cpp`)

### REQ-SE05X-008

An answer with a missing, extra or wrongly sized field is an error, and no byte is read or written outside the
answer and the caller's buffer.

- **Status:** proposed, version 1
- **Source:** AN12543 chapter 4 (response tables); design decision
- **Safety requirement.** If it fails: A malformed answer is used as a value, or overwrites memory.
- **Code:** `inc/se05x_apdu.hpp`, `src/se05x_hrot.ipp`

Tests:

- A parameter block too short for its fields is refused, not skipped (`tests/test_t1_codec.cpp`)
- An AEAD answer with too much output leaves no tag and no length behind (`tests/test_apdu_replies.cpp`)
- An answer bigger than the buffer: BufferTooSmall, zeroed, and the link stays in step (`tests/test_t1_link.cpp`)
- An attested answer with a buffer too small leaves no unverified data behind (`tests/test_apdu_replies.cpp`)
- An attribute block with the longest policy is taken, one byte more is refused (`tests/test_apdu_replies.cpp`)
- Card manager: malformed and refused answers (`tests/test_perso.cpp`)
- Damaged replies: identity, management and object information (`tests/test_apdu_replies.cpp`)
- Damaged replies: signatures, secrets and crypto results (`tests/test_apdu_replies.cpp`)
- Every command: an empty answer where none is due, and junk in neither form (`tests/test_apdu_replies.cpp`)
- Guards: a counter that is not 4 bytes wide is FrameError, never a floor (`tests/test_hrot_guards.cpp`)
- Guards: a short Load chunk fails and the output is wiped (`tests/test_hrot_guards.cpp`)
- One field of the wrong length is enough to refuse a reply (`tests/test_apdu_replies.cpp`)
- PERSO: malformed answers are FrameError (`tests/test_perso.cpp`)
- ParseAtr refuses every truncation and a trailing byte (`tests/test_t1_codec.cpp`)
- ParseCip refuses truncations, a trailing byte and bad field values (`tests/test_t1_codec.cpp`)
- TlvReader refuses a value that runs past the buffer and does not consume it (`tests/test_apdu_tlv.cpp`)
- fuzz\_apdu\_replies\_corpus (`tests/fuzz/fuzz_apdu_replies.cpp`)
- fuzz\_apdu\_response\_corpus (`tests/fuzz/fuzz_apdu_response.cpp`)
- fuzz\_atr\_cip\_corpus (`tests/fuzz/fuzz_atr_cip.cpp`)
- fuzz\_card\_answers\_corpus (`tests/fuzz/fuzz_card_answers.cpp`)

## Secure channels

### REQ-SE05X-009

Once platform SCP03 has been open, no applet command is sent in the clear until `Close()`. A lost channel needs
`Recover()` or `Open()`.

- **Status:** proposed, version 1
- **Source:** AN12543 3.5 (platform SCP03); S-11 to S-13
- **Safety requirement.** If it fails: Secrets or unprotected commands go over the bus after a fault or an attack.
- **Code:** `src/se05x_device_core.ipp`

Tests:

- Recovery: platform SCP03 lost is never replaced by the plain link (`tests/test_device_recovery.cpp`)
- Recovery: under platform SCP03 the 0x66A6 ladder opens platform SCP03 again (`tests/test_device_recovery.cpp`)
- Sessions: the applet stage never sends in the clear once platform SCP03 is required
  (`tests/test_device_sessions.cpp`)

### REQ-SE05X-010

On a channel with R-MAC, an answer that is not the chip's own answer to that command is refused with
`SecureChannelError`, and the channel closes. The one exception is the plain 9000 that ends a session on
`DeleteAll`, accepted once.

- **Status:** proposed, version 1
- **Source:** GPC_SPE_014 (R-MAC)
- **Safety requirement.** If it fails: An answer forged on the bus is taken as the chip's.
- **Code:** `src/se05x_scp03.ipp`

Tests:

- A bare 9000 is accepted once after ExpectSessionEnd, never on a later answer (`tests/test_scp03.cpp`)
- An error status word with bytes in front of it is refused (no R-MAC on errors) (`tests/test_scp03_tamper.cpp`)
- Every flipped byte of a C-MAC + R-MAC response is caught, short answers included (`tests/test_scp03_tamper.cpp`)
- Every flipped byte of a Full response is SecureChannelError and closes the channel (`tests/test_scp03_tamper.cpp`)
- Short, empty and truncated responses are refused (`tests/test_scp03_tamper.cpp`)
- The secure messaging engine works to its last buffer byte and refuses one less (`tests/test_scp03.cpp`)
- Under the session a tampered response closes it; a lost close is reported (`tests/test_eckey.cpp`)
- fuzz\_scp03\_unwrap\_corpus (`tests/fuzz/fuzz_scp03_unwrap.cpp`)

### REQ-SE05X-011

An SCP03, AESKey or ECKey handshake with a wrong key, cryptogram or receipt leaves no session open and no session
key in the crypto port.

- **Status:** proposed, version 1
- **Source:** GPC_SPE_014; AN12543 3.6.3.2 and 3.6.3.3, pp. 33-34
- **Safety requirement.** If it fails: The driver talks to an impostor chip, or keeps keys of a failed session.
- **Code:** `src/se05x_eckey.ipp`, `src/se05x_scp03.ipp`

Tests:

- A bad card cryptogram is SecureChannelError; the host stops after the limit (`tests/test_scp03_tamper.cpp`)
- A failure at each handshake step leaves no channel and no session key (`tests/test_scp03_tamper.cpp`)
- A lost answer at each handshake step leaves no session and no key (`tests/test_eckey.cpp`)
- A wrong receipt is SecureChannelError, counted; skipping the check opens (A15 knob) (`tests/test_eckey.cpp`)
- A wrong static key fails EXTERNAL AUTHENTICATE or the card cryptogram, counted (`tests/test_scp03_tamper.cpp`)
- Device ECKey: whichever crypto call fails, no session opens and no key is left (`tests/device_eckey_on.cpp`)
- Device ECKey: whichever frame of the handshake is lost for good, no session opens (`tests/device_eckey_on.cpp`)
- Every flipped byte of the chip's authentication answer fails the handshake (`tests/test_eckey.cpp`)
- Sessions: a wrong AESKey is refused, the applet is selected again, nothing half open
  (`tests/test_device_sessions.cpp`)
- Sweep: whichever crypto call fails, the job fails and every session key is released
  (`tests/device_fault_sweeps.cpp`)
- fuzz\_handshakes\_corpus (`tests/fuzz/fuzz_handshakes.cpp`)

### REQ-SE05X-012

`BeginEcKeySession()` opens only with the chip's ECKA public key that an attested read has verified since `Open()`.

- **Status:** proposed, version 1
- **Source:** AN12543 3.6.3.3, pp. 33-34; design decision
- **Safety requirement.** If it fails: The session is opened with an attacker's key.
- **Code:** `src/se05x_device_crypto.ipp`

Tests:

- Sessions: ECKey needs the ECKA key verified by an attested read in this open (`tests/test_device_sessions.cpp`)
- Sessions: an ECKA key signed by another attestation key is AttestationInvalid (`tests/test_device_sessions.cpp`)
- Sessions: an attested ECKA key that is no uncompressed point is refused (`tests/test_device_sessions.cpp`)

### REQ-SE05X-013

A UserID credential without an attempt limit is refused before anything is sent, and the host stops trying a
credential after its own limit of failures in a row.

- **Status:** proposed, version 1
- **Source:** AN12543 4.7.1.5, Table 120; S-14
- **Safety requirement.** If it fails: A secret can be guessed without limit, or the host locks the credential.
- **Code:** `inc/se05x_secret.hpp`, `src/se05x_scp03.ipp`

Tests:

- AttemptLimiter counts failures in a row and a success starts again (`tests/test_scp_secret.cpp`)
- Sessions: a UserID object with an infinite counter is refused before sending (S-14)
  (`tests/test_device_sessions.cpp`)
- Sessions: a wrong UserID value is AuthFailed, reselected, then locked on the host
  (`tests/test_device_sessions.cpp`)
- UserID session: wrong values are counted and the host stops at its limit (`tests/test_scp03_tamper.cpp`)
- UserID: an infinite attempt counter is refused in every generation (S-14) (`tests/test_scp_secret.cpp`)

## Keys, attestation and storage

### REQ-SE05X-014

The facade uses keys and counters only when the chip's answers are authenticated, and moves data the caller marks
secret only when the traffic is also encrypted both ways. Otherwise it returns `PolicyDenied` and sends nothing.
`Attest()` is the exception: it checks the chip's own signature.

- **Status:** proposed, version 1
- **Source:** S-14
- **Safety requirement.** If it fails: A forged answer is trusted, or a secret is readable on the bus.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Facade: a UserID session alone is no secure messaging (S-14) (`tests/test_hrot_keys.cpp`)
- Facade: without secure messaging keys and counters are refused, nothing is sent (`tests/test_hrot_keys.cpp`)
- Guards: Sign and RaiseCounterTo need authenticated answers; nothing is sent (`tests/test_hrot_guards.cpp`)
- Integrity: C-MAC and R-MAC admits keys and counters, not secrets (`tests/test_hrot_integrity.cpp`)
- Integrity: platform SCP03 at C-MAC only answers nothing the facade trusts (`tests/test_hrot_integrity.cpp`)

### REQ-SE05X-015

An attested read is accepted only when the signature, the host's nonce or the echoed command, the chip's identity
and a later timestamp all match.

- **Status:** proposed, version 1
- **Source:** AN12543 3.2.7.2, p. 19, and 3.9, p. 42; S-09
- **Safety requirement.** If it fails: A forged, replayed or foreign attestation is accepted.
- **Code:** `src/se05x_attest.ipp`

Tests:

- Facade: Attest refuses a wrong trusted key and another chip's identity (`tests/test_hrot_keys.cpp`)
- Facade: a replayed attested answer is refused (host nonce, strict timestamp order) (`tests/test_hrot_keys.cpp`)
- Format 1: the echo must equal the nonce; the signature covers the values (`tests/test_attest.cpp`)
- Format 2 refuses a changed command, data, timestamp order or echoed command (`tests/test_attest.cpp`)
- Integrity: an attested answer older than the last accepted is refused across a reopen
  (`tests/test_hrot_integrity.cpp`)
- Timestamps compare most significant byte first and allow equality (`tests/test_attest.cpp`)

### REQ-SE05X-016

A counter made by `CreateCounter()` cannot be lowered, deleted or created again with a lower value, except by a
factory reset.

- **Status:** proposed, version 1
- **Source:** AN12543 4.7.1.6 and 3.2.1.7, p. 7; design decision
- **Safety requirement.** If it fails: An old, vulnerable image passes the anti-rollback check.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Counters: a version at or above the floor passes, one below it fails closed (`tests/test_hrot_storage.cpp`)
- Counters: create, increment, raise in one APDU, never lower (`tests/test_hrot_storage.cpp`)
- Integrity: a counter policy grants no delete, a key policy no write or delete (`tests/test_hrot_integrity.cpp`)
- Integrity: the floor cannot be lowered by delete and re-create (`tests/test_hrot_integrity.cpp`)

### REQ-SE05X-017

The facade adopts an existing object only when its class, origin, lifetime and policy are exactly what the facade
would have created.

- **Status:** proposed, version 1
- **Source:** AN12543 3.2.4, Tables 3 and 4; design decision
- **Safety requirement.** If it fails: A key planted or exported by someone else is used as the device's own.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Integrity: Find and CreateCounter adopt only what the facade could have made (`tests/test_hrot_integrity.cpp`)
- Integrity: a failed ReadType or a failed raise ends adoption with the error (`tests/test_hrot_integrity.cpp`)
- Integrity: the adoption check compares class, origin, policy and lifetime each on its own
  (`tests/test_hrot_integrity.cpp`)

### REQ-SE05X-018

Data whose store was cut short is never returned as a value.

- **Status:** proposed, version 1
- **Source:** Design decision
- **Safety requirement.** If it fails: Half a certificate or secret is used as a whole one.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Integrity: Load and Attest refuse an object without its completion marker (`tests/test_hrot_integrity.cpp`)
- Integrity: a store cut short before its completion marker is never read back as data
  (`tests/test_hrot_integrity.cpp`)
- Integrity: a store that fails after the create leaves no partial object (`tests/test_hrot_integrity.cpp`)
- Integrity: a store whose first chunk created the object and then failed leaves nothing
  (`tests/test_hrot_integrity.cpp`)
- Integrity: a value cut short under a valid signature is refused by Attest and Load
  (`tests/test_hrot_integrity.cpp`)
- Sweep: whichever command of a facade call the chip refuses, the call reports it (`tests/device_fault_sweeps.cpp`)

### REQ-SE05X-019

A peer key or trust anchor that is not a point on P-256 is refused before anything is sent.

- **Status:** proposed, version 1
- **Source:** SEC 1 (public key validation)
- **Safety requirement.** If it fails: An invalid point leaks the private key or breaks the shared secret.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Guards: a coordinate at or above p is refused although it satisfies the equation mod p
  (`tests/test_hrot_guards.cpp`)
- Guards: a peer or trust anchor that is not on P-256 is refused before sending (`tests/test_hrot_guards.cpp`)
- Guards: a peer point that is not uncompressed is refused before sending (`tests/test_hrot_guards.cpp`)

### REQ-SE05X-020

On a chip with a throughput limit, a facade call starts only when its worst-case number of APDUs still fits;
otherwise it returns `ThroughputLimited` and sends nothing.

- **Status:** proposed, version 1
- **Source:** AN13904, p. 28 (one million APDUs in 34 days); S-17
- **Safety requirement.** If it fails: The chip blocks in the middle of an operation, for the rest of its window.
- **Code:** `src/se05x_hrot.ipp`

Tests:

- Budget: a call past the window's ceiling is refused before anything is sent (`tests/test_hrot_storage.cpp`)
- Budget: a multi-APDU call is refused whole, not cut short (`tests/test_hrot_storage.cpp`)
- Budget: counts every APDU; the limit applies on the SE052F only (`tests/test_hrot_storage.cpp`)
- Guards: every facade path stays within its admitted cost at the budget's edge (`tests/test_hrot_guards.cpp`)
- Guards: the key, erase and counter calls are refused one APDU short of their cost (`tests/test_hrot_guards.cpp`)
- Integrity: the budget keeps the APDUs sent before a reopen (`tests/test_hrot_integrity.cpp`)

### REQ-SE05X-021

A policy that makes a private key readable, contradicts itself, or uses a rule the applet or object class does not
have is refused on the host.

- **Status:** proposed, version 1
- **Source:** AN12543 3.7 and Tables 15, 63; AN12413 Tables 11, 50; S-03
- **Safety requirement.** If it fails: A key is stored with fewer protections than the caller asked for.
- **Code:** `inc/se05x_policy.hpp`

Tests:

- A policy over the chip's 255 bytes is refused, not cut short (`tests/test_policy.cpp`)
- Applet 3.x rule table per class (AN12413 Table 11) (`tests/test_policy.cpp`)
- Applet 7.x rule table per class (AN12543 Table 15) (`tests/test_policy.cpp`)
- Chip rules: unique authentication objects, at most 8 policies, no extension rules (`tests/test_policy.cpp`)
- Device: a policy built for applet 3.x is refused on a 7.x chip before sending (`tests/test_device_open.cpp`)
- Integrity: a facade key can do what its use names and nothing else (`tests/test_hrot_integrity.cpp`)
- Limits: a policy that contradicts itself is refused, whatever the profile (`tests/test_limits.cpp`)
- Limits: a private key is never readable; extensions come with their rule (`tests/test_limits.cpp`)
- Limits: the strict profile wants the lifecycle forbidden, SCP03 on and no export (`tests/test_limits.cpp`)
- Open needs a reason; contradictions and private reads are refused in any profile (`tests/test_policy.cpp`)
- Strict needs explicit write, delete and generate refusals, and secure messaging (`tests/test_policy.cpp`)
- compile\_fail\_policy\_rule\_invalid\_for\_class (`tests/compile_fail/policy_rule_invalid_for_class.cpp`)

## What cannot be undone

### REQ-SE05X-022

An irreversible command is sent only in a build with `SE05X_ENABLE_IRREVERSIBLE`, with the confirmation of that
operation and in a session of the role it needs.

- **Status:** proposed, version 1
- **Source:** S-10
- **Safety requirement.** If it fails: The chip is locked, restricted or wiped by mistake.
- **Code:** `src/se05x_device_objects.ipp`, `src/se05x_irreversible.ipp`

Tests:

- Confirmation binds to one operation and its phrase (`tests/test_contract.cpp`)
- Irreversible, flag off: no plan exists, the chip is never touched (`tests/test_irreversible.cpp`)
- Irreversible: Apply refuses an unprepared plan, a wrong phrase and a foreign plan (`tests/test_irreversible.cpp`)
- Irreversible: a plan needs the role of its command and an open device (`tests/test_irreversible.cpp`)
- Irreversible: a wrong confirmation and a wrong role send nothing (`tests/test_device_lifecycle.cpp`)
- PERSO writes and module deletion are never sent, even confirmed (`tests/test_perso.cpp`)
- PUT KEY is never sent: confirmed it is Unsupported, unconfirmed refused (`tests/test_perso.cpp`)
- Tables: exactly the five commands that cannot be undone are marked irreversible (`tests/test_wire_tables.cpp`)
- With the flag on, an irreversible call without a valid confirmation is refused (`tests/test_contract.cpp`)
- compile\_fail\_confirmation\_wrong\_operation (`tests/compile_fail/confirmation_wrong_operation.cpp`)
- compile\_fail\_execute\_irreversible\_command (`tests/compile_fail/execute_irreversible_command.cpp`)
- compile\_fail\_irreversible\_apply\_wrong\_confirmation
  (`tests/compile_fail/irreversible_apply_wrong_confirmation.cpp`)
- compile\_fail\_irreversible\_flag\_off (`tests/compile_fail/irreversible_flag_off.cpp`)

### REQ-SE05X-023

Key and secret buffers of the driver are overwritten when they are released, and no log line holds their content.

- **Status:** proposed, version 1
- **Source:** S-01 to S-08
- **Safety requirement.** If it fails: A key can be read from memory or from a log.
- **Code:** `inc/se05x_secret.hpp`

Tests:

- ReleaseKey and the destructor leave no key byte in the port's memory (S-01) (`tests/test_scp_crypto.cpp`)
- SecretBuffer wipes on Reserve, on Wipe and on destruction (`tests/test_scp_secret.cpp`)
- Transient bus errors are retried; the log gets records without payload (`tests/test_t1_faults.cpp`)
- Zeroize clears every byte, and an empty span is fine (`tests/test_scp_secret.cpp`)

## Certificates

### REQ-SE05X-024

`VerifyChain()` accepts a chain only when every signature, name, validity period, CA flag, path length and key usage
holds up to one of the caller's trust anchors, and every certificate is DER without an unknown critical extension.

- **Status:** proposed, version 1
- **Source:** RFC 5280 (path validation, critical extensions); X.690 (DER)
- **Safety requirement.** If it fails: A forged, expired or misused certificate is trusted.
- **Code:** `inc/se05x_pki_verify.hpp`

Tests:

- PKI X.509: an unknown critical extension is refused, never ignored (`tests/test_pki_x509.cpp`)
- PKI X.509: trailing and missing bytes are refused (`tests/test_pki_x509.cpp`)
- PKI damage: a certificate with one signed byte changed never verifies (`tests/test_pki_damage.cpp`)
- PKI verifier: a valid signature with another key type or one length off is refused (`tests/test_pki_csr.cpp`)
- PKI verify: a certificate the parser refuses stops the chain (`tests/test_pki_verify.cpp`)
- PKI verify: a changed signature or a changed TBS fails the signature check (`tests/test_pki_verify.cpp`)
- PKI verify: an issuer must be a CA with keyCertSign (`tests/test_pki_verify.cpp`)
- PKI verify: names chain byte for byte; no anchor for the top issuer (`tests/test_pki_verify.cpp`)
- PKI verify: pathLenConstraint and the anchor's path length (`tests/test_pki_verify.cpp`)
- PKI verify: the end entity: required key usage, CA as leaf (`tests/test_pki_verify.cpp`)
- PKI verify: trust anchors come from CA certificates only (`tests/test_pki_verify.cpp`)
- PKI verify: validity includes both ends; outside it is NotYetValid or Expired (`tests/test_pki_verify.cpp`)
- fuzz\_pki\_x509\_corpus (`tests/fuzz/fuzz_pki_x509.cpp`)

### REQ-SE05X-025

`pki::StoreCertificate()` never overwrites an object, refuses a policy that lets anyone else change it, and succeeds
only when the certificate reads back the same.

- **Status:** proposed, version 1
- **Source:** Design decision
- **Safety requirement.** If it fails: The device's certificate is replaced, or is stored damaged.
- **Code:** `inc/se05x_pki_device.hpp`

Tests:

- PKI store: a policy that lets anyone change the certificate is refused, nothing sent (`tests/test_pki_device.cpp`)
- PKI store: an existing object is never overwritten (`tests/test_pki_device.cpp`)
- PKI store: the read-back comparison: other bytes, fewer bytes, a failed read (`tests/test_pki_device.cpp`)
