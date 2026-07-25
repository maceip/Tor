# Security Audit Report: Tor TLS/Channel/Connection Layer

**Scope:** TLS layer, OR channel authentication, and connection handling  
**Date:** 2026-07-25  
**Audited files:**
- `src/core/or/channeltls.c`
- `src/lib/tls/tortls.c`, `src/lib/tls/tortls_openssl.c`
- `src/core/or/connection_or.c`
- `src/core/proto/proto_ext_or.c`
- `src/feature/relay/ext_orport.c`
- `src/core/or/channel.c`
- `src/feature/nodelist/torcert.c`

---

## Finding 1: NULL Pointer Dereference / Use-After-NULL in `connection_or_about_to_close()`

**Severity: HIGH**  
**Type: Memory safety — NULL pointer dereference (crash / denial of service)**

### Location
`src/core/or/connection_or.c`, lines 760–777

### Description
In `connection_or_about_to_close()`, the code first sets `or_conn->chan = NULL` at line 767, then dereferences `or_conn->chan` at line 777 via `TLS_CHAN_TO_BASE(or_conn->chan)`. This will pass a NULL pointer to `TLS_CHAN_TO_BASE`, which ultimately resolves to a dereference of `NULL->base_`, crashing the process.

### Evidence
```c
// Lines 760-767: Channel is NULLed out
if (or_conn->chan) {
    channel_closed(TLS_CHAN_TO_BASE(or_conn->chan));
    or_conn->chan->conn = NULL;
    or_conn->chan = NULL;  // <-- chan set to NULL
}

// Lines 771-777: chan is dereferenced again
if (conn->state != OR_CONN_STATE_OPEN) {
    if (connection_or_nonopen_was_started_here(or_conn)) {
      ...
      // Line 777: DEREF of NULL
      entry_guard_chan_failed(TLS_CHAN_TO_BASE(or_conn->chan));
```

### Attack Path
1. An attacker opens a TLS connection to a Tor relay.
2. The attacker initiates but does not complete the OR handshake (connection state is not `OR_CONN_STATE_OPEN`).
3. The attacker then abruptly resets the TCP connection or sends malformed data causing the connection to be marked for close.
4. When `connection_or_about_to_close()` runs, it enters the `if (or_conn->chan)` block, NULLs out `chan`, then enters the `if (conn->state != OR_CONN_STATE_OPEN)` block.
5. If `connection_or_nonopen_was_started_here()` returns true (which it does when `conn->tls` is NULL—possible in early proxy/connection states), `TLS_CHAN_TO_BASE(or_conn->chan)` dereferences NULL, crashing the relay.
6. Repeated exploitation causes a persistent denial of service against the relay.

**Note:** The path through this code requires `connection_or_nonopen_was_started_here()` to return true. For an *incoming* connection, `!tor_tls_is_server(conn->tls)` would return false, so the crash path only triggers for connections *we* initiated that fail before the handshake completes. This limits the external attack surface but it can be triggered by a relay that is a target of an outgoing connection from the victim relay. A malicious relay that deliberately causes handshake failures on incoming connections from victim relays would trigger this crash on the victim.

---

## Finding 2: `describe_transport` Static Buffer Race / Stale Pointer

**Severity: LOW**  
**Type: Memory safety — use of static buffer**

### Location
`src/core/or/channeltls.c`, lines 486–511

### Description
`channel_tls_describe_transport_method()` uses a `static char *buf` that is freed and re-allocated on each call. If any code caches the returned `const char *` pointer and the function is called again (even from the same thread), the previously returned pointer becomes a dangling reference to freed memory.

### Evidence
```c
static const char *
channel_tls_describe_transport_method(channel_t *chan)
{
  static char *buf = NULL;
  ...
  if (buf) tor_free(buf);         // <-- frees previous buffer
  tor_asprintf(&buf, ...);        // <-- allocates new buffer
  rv = buf;
  ...
  return rv;
}
```

### Attack Path
This is primarily a code-quality concern. The pattern is used for logging strings and the static buffer approach is an intentional design choice in Tor. No direct external attack vector exists unless a caller caches and later uses the stale pointer, which does not appear to happen in the current codebase. Severity is low because exploitation requires a future code change introducing a caching caller.

---

## Finding 3: NETINFO Cell Address Spoofing Influences Canonical Status

**Severity: MEDIUM**  
**Type: Logic bug — insufficient validation of peer-supplied data affecting routing decisions**

### Location
`src/core/or/channeltls.c`, lines 1875–1901

### Description
When processing a NETINFO cell, a remote peer's self-reported list of addresses (`n_other_addrs` / `my_addrs`) is used to determine whether the connection is "canonical." If the remote peer claims an address that matches the actual connection source address, the connection is marked canonical via `connection_or_set_canonical()`. This can be done by any peer, including an unauthenticated one.

A canonical connection is preferred for new circuits over non-canonical ones. By claiming canonicity, an attacker with a compromised or rogue relay can ensure their connection is preferred when multiple connections exist to the same identity, potentially increasing their traffic interception capability.

### Evidence
```c
// Lines 1875-1901 in channeltls.c
n_other_addrs = netinfo_cell_get_n_my_addrs(netinfo_cell);
for (uint8_t i = 0; i < n_other_addrs; i++) {
    ...
    if (tor_addr_eq(&addr, &TO_CONN(chan->conn)->addr)) {
      connection_or_set_canonical(chan->conn, 1);
      break;
    }
}
```

### Attack Path
1. An attacker runs a relay and obtains valid keys for a target relay identity (e.g., by stealing keys or exploiting a relay).
2. The attacker connects to a victim relay from the same IP address as the legitimate relay.
3. In the NETINFO cell, the attacker includes the connection's source IP in the `my_addrs` list.
4. The victim marks this connection as canonical, causing it to be preferred over a legitimate non-canonical connection.
5. Combined with other attacks (e.g., key theft), this allows the attacker's connection to be used for circuits instead of the legitimate relay's connection.

**Mitigating factor:** The comment in the code at line 1890 acknowledges this is by design—"canonical" means the peer *claims* it, not that it's independently verified. The real defense is at the point where circuits choose relays. Severity is medium because it only amplifies other attacks (key compromise) and doesn't provide a standalone exploit.

---

## Finding 4: NETINFO Processed Before Client Authentication on Server Side

**Severity: MEDIUM**  
**Type: Logic bug — security-relevant decisions made before authentication**

### Location
`src/core/or/channeltls.c`, lines 1769–1966

### Description
On the server side, when a v3 handshake client sends a NETINFO cell *without* first sending an AUTHENTICATE cell, the server processes the NETINFO cell and transitions the connection to `OR_CONN_STATE_OPEN`. The client is then marked as unauthenticated (a "client" endpoint) but the connection still reaches the OPEN state.

The concern is at line 1938: if the client never sent a NETINFO before, the server sends its own NETINFO in response. This happens *regardless* of authentication status of the peer. While the code correctly marks unauthenticated peers as "clients" (line 1813), the server still:
- Reveals its own addresses in its NETINFO response (lines 1938–1946)
- Accepts and acts on the client's NETINFO timing information (clock skew detection)
- Sets canonical flags based on unauthenticated peer claims

### Evidence
```c
// Line 1812: Server processes unauthenticated client
} else {
    if (!(chan->conn->handshake_state->authenticated)) {
        mark_channel_tls_endpoint_as_client(chan);
    }
}
...
// Line 1938: Server may send its own NETINFO to unauthenticated peer
if (! chan->conn->handshake_state->sent_netinfo) {
    if (connection_or_send_netinfo(chan->conn) < 0) {
```

### Attack Path
1. An unauthenticated client connects to a relay via the v3 link protocol.
2. The client sends VERSIONS, then immediately sends NETINFO without CERTS or AUTHENTICATE.
3. The relay processes the NETINFO, sending back its own NETINFO which reveals its self-perceived addresses.
4. Although the peer is correctly marked as a "client" and cannot be used for circuits, the relay leaks potentially sensitive address information to an unauthenticated party.

**Mitigating factor:** Relay addresses are typically public (in the consensus). For bridge relays, `BridgeRelay` mode suppresses some address information in the NETINFO cell (via `connection_or_send_netinfo` at line 2340–2354 checking `public_server_mode`), but some address information may still leak.

---

## Finding 5: PADDING_NEGOTIATE Counter Shared with NETINFO

**Severity: INFORMATIONAL**  
**Type: Code quality — incorrect statistics counter**

### Location
`src/core/or/channeltls.c`, lines 1153–1155

### Description
When a `CELL_PADDING_NEGOTIATE` cell is received, the code increments `stats_n_netinfo_cells_processed` instead of a padding-negotiate-specific counter. This is a copy-paste error that causes NETINFO cell statistics to be inflated and no specific tracking of PADDING_NEGOTIATE cells.

### Evidence
```c
case CELL_PADDING_NEGOTIATE:
    ++stats_n_netinfo_cells_processed;  // <-- Wrong counter, should be padding_negotiate
    PROCESS_CELL(padding_negotiate, cell, chan);
    break;
```

### Impact
No direct security impact. Misleading statistics could mask monitoring of unusual network behavior (e.g., flood of PADDING_NEGOTIATE cells would inflate NETINFO count).

---

## Summary of Non-Findings (Areas Reviewed With No Vulnerabilities Found)

### TLS Certificate Verification
The `always_accept_verify_cb()` function in `tortls_openssl.c` unconditionally returns 1 (accept). This is **by design** — Tor does not rely on OpenSSL's certificate verification. Instead, Tor implements its own certificate chain validation in `or_handshake_certs_check_both()` / `or_handshake_certs_rsa_ok()` / `or_handshake_certs_ed25519_ok()` in `torcert.c`, which is called during CERTS cell processing in `channel_tls_process_certs_cell()`. The validation checks:
- X.509 chain validity
- Certificate expiration against current time
- TLS key matching link certificate
- Ed25519 certificate chain integrity
- RSA cross-certification

### Extended ORPort Authentication
The ExtOR cookie authentication in `ext_orport.c` uses `tor_memneq()` for hash comparison, which is implemented via `tor_memeq()` — a constant-time comparison function. This prevents timing side-channel attacks on the cookie authentication.

### AUTHENTICATE Cell Verification
The AUTHENTICATE cell processing in `channel_tls_process_authenticate_cell()` properly:
- Checks all preconditions (state, protocol version, prior CERTS cell)
- Computes the expected cell body and compares it to the received one
- Verifies Ed25519 signatures
- Only marks the connection as authenticated after all checks pass

### Handshake State Machine
The handshake state machine properly enforces cell ordering:
- `command_allowed_before_handshake()` limits pre-handshake cells to VERSIONS, VPADDING, AUTHORIZE
- CERTS cell processing checks for duplicate cells, connection state, and prior authentication
- AUTH_CHALLENGE checks for proper ordering (after CERTS, before AUTHENTICATE)
- NETINFO cell reception is gated on `can_process_netinfo_cell()` which validates state and protocol version

### TLS Configuration
The TLS context setup in `tor_tls_context_new()` properly:
- Enforces TLS 1.2 minimum
- Disables TLS tickets
- Disables compression (CRIME mitigation)
- Disables session resumption on renegotiation
- Disables client renegotiation
- Uses ECDHE key exchange with safe curves
