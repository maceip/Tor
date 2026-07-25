# Security Audit Report: Tor Directory Descriptor Parsing & Consensus Handling

**Scope**: Directory descriptor parsing, consensus handling, and related code  
**Date**: 2026-07-25  
**Auditor**: Automated Security Review  

---

## Executive Summary

A thorough review of the Tor directory parsing subsystem was conducted covering
router descriptor parsing, consensus/vote parsing, microdescriptor parsing,
authority certificate parsing, common parsing utilities, consensus processing,
router list management, directory client code, and directory cache code.

The Tor codebase demonstrates strong defensive programming practices overall:
robust signature verification chains, extensive input validation via token
tables, memory-safe allocation via memory arenas, and object-size limits
throughout the parsing pipeline. The findings below represent areas where
validation could be tightened, but none constitute a critical vulnerability
with a straightforward remote exploitation path against a fully up-to-date Tor
instance.

---

## Finding 1: Fail-Open Error Handling on Malformed `legacy-dir-key` in Votes

**File**: `src/feature/dirparse/ns_parse.c`  
**Lines**: 1444–1459  
**Severity**: Low–Medium  
**Category**: Fail-open error handling in validation

### Description

When parsing a vote document, if the `legacy-dir-key` token contains a
malformed hex digest, the code logs a warning but **does not reject the vote**.
Processing continues with the `legacy_id_digest` field either zeroed or
partially written.

### Evidence

```c
// ns_parse.c:1444-1459
if (ns->type != NS_TYPE_CONSENSUS &&
    (tok = find_opt_by_keyword(tokens, K_LEGACY_DIR_KEY))) {
    int bad = 1;
    if (strlen(tok->args[0]) == HEX_DIGEST_LEN) {
      networkstatus_voter_info_t *voter_0 = smartlist_get(ns->voters, 0);
      if (base16_decode(voter_0->legacy_id_digest, DIGEST_LEN,
                        tok->args[0], HEX_DIGEST_LEN) != DIGEST_LEN)
        bad = 1;    // <-- decode failed, but no goto err
      else
        bad = 0;
    }
    if (bad) {
      log_warn(LD_DIR, "Invalid legacy key digest %s on vote.",
               escaped(tok->args[0]));
      // WARNING ONLY - no goto err; vote is accepted regardless
    }
}
```

### Attack Path

1. A compromised or buggy directory authority submits a vote containing a
   malformed `legacy-dir-key` value.
2. Peer authorities parse this vote. The malformed `legacy_id_digest` is
   accepted with only a log warning.
3. The zeroed or partially-decoded `legacy_id_digest` could interfere with
   the consensus-building key-rotation logic: the zero digest might match
   unexpected entries in `networkstatus_get_voter_by_id` lookups, or could
   cause subtle misbehavior in signature verification for legacy keys during
   consensus computation.

### Impact

Limited to directory authority operation. A single compromised authority
could inject a malformed vote that disrupts the consensus-building process
for legacy key handling. The blast radius is constrained because consensus
building requires agreement from a majority of authorities.

---

## Finding 2: Silent Parse Failure for Router Status Ports in Consensus

**File**: `src/feature/dirparse/ns_parse.c`  
**Lines**: 393–396  
**Severity**: Low  
**Category**: Missing validation of parsed fields

### Description

In `routerstatus_parse_entry_from_string`, the OR port and Dir port fields
from consensus `r` lines are parsed using `tor_parse_long` with `NULL` passed
for the `ok` parameter. If parsing fails (non-numeric data, out of range),
`tor_parse_long` silently returns 0 and the port is set to 0 without error.

### Evidence

```c
// ns_parse.c:393-396
rs->ipv4_orport = (uint16_t) tor_parse_long(tok->args[6+offset],
                                            10,0,65535,NULL,NULL);
rs->ipv4_dirport = (uint16_t) tor_parse_long(tok->args[7+offset],
                                             10,0,65535,NULL,NULL);
```

Compare with `router_parse_entry_from_string` in `routerparse.c:536-547`
which properly checks the `ok` flag and rejects the descriptor on failure:

```c
// routerparse.c:536-541
router->ipv4_orport =
    (uint16_t) tor_parse_long(tok->args[2],10,0,65535,&ok,NULL);
if (!ok) {
    log_warn(LD_DIR,"Invalid OR port %s", escaped(tok->args[2]));
    goto err;
}
```

### Attack Path

1. An attacker cannot directly exploit this because consensus documents are
   signed by a majority of directory authorities.
2. However, if a consensus were to contain a malformed port field (due to a
   bug in the consensus-building code or a targeted attack on the voting
   process), client-side parsing would silently accept `orport=0` for
   affected relays.
3. A relay with `orport=0` would be unreachable, effectively removing it
   from the usable network.

### Impact

Minimal in practice because consensus documents are produced and signed by
trusted authorities. This is primarily a robustness/consistency concern
rather than an exploitable vulnerability. The inconsistency with how router
descriptors validate the same fields is noteworthy for code quality.

---

## Finding 3: Non-Fatal Validation of `extra-info-digest` in Router Descriptors

**File**: `src/feature/dirparse/routerparse.c`  
**Lines**: 924–941  
**Severity**: Low  
**Category**: Fail-open error handling in validation

### Description

When parsing the `extra-info-digest` field of a router descriptor, if the
hex digest value is malformed (wrong length or fails to decode), a warning is
logged but **the descriptor is not rejected**. The digest field remains
zero-initialized.

### Evidence

```c
// routerparse.c:924-941
if ((tok = find_opt_by_keyword(tokens, K_EXTRA_INFO_DIGEST))) {
    tor_assert(tok->n_args >= 1);
    if (strlen(tok->args[0]) == HEX_DIGEST_LEN) {
      if (base16_decode(router->cache_info.extra_info_digest, DIGEST_LEN,
                        tok->args[0], HEX_DIGEST_LEN) != DIGEST_LEN) {
          log_warn(LD_DIR,"Invalid extra info digest");
          // NO goto err - descriptor accepted with zero digest
      }
    } else {
      log_warn(LD_DIR, "Invalid extra info digest %s",
               escaped(tok->args[0]));
      // NO goto err - descriptor accepted with zero digest
    }

    if (tok->n_args >= 2) {
      if (digest256_from_base64(router->cache_info.extra_info_digest256,
                                tok->args[1]) < 0) {
        log_warn(LD_DIR, "Invalid extra info digest256 %s",
                 escaped(tok->args[1]));
        // NO goto err - descriptor accepted with zero digest256
      }
    }
}
```

### Attack Path

1. A malicious relay publishes a router descriptor containing a deliberately
   malformed `extra-info-digest` field. The descriptor itself is signed
   correctly and passes all cryptographic verification.
2. Caches and clients accept this descriptor with a zeroed
   `extra_info_digest`.
3. This prevents the matching of the relay's extra-info document to its
   router descriptor, which could cause directory caches to fail to serve
   the extra-info or to serve mismatched extra-info documents.
4. Repeated by many relays, this could cause minor disruption to extra-info
   fetching infrastructure.

### Impact

Low. Extra-info documents contain bandwidth statistics and other metadata
used primarily for network analysis. The failure to match extra-info to
descriptors does not affect circuit building or relay selection. The
malicious relay's own descriptor is still correctly signed and usable.

---

## Finding 4: Potential Length Mismatch in Consensus Download Handling

**File**: `src/feature/dirclient/dirclient.c`  
**Lines**: 2295–2301  
**Severity**: Low  
**Category**: Integer overflow / length calculation

### Description

When processing a freshly downloaded consensus (not a diff), the code assigns
`consensus = body` but then passes `strlen(consensus)` as the length to
`networkstatus_set_current_consensus` instead of using the known `body_len`
value.

### Evidence

```c
// dirclient.c:2292-2301
} else {
    log_info(LD_DIR,"Received consensus directory (body size %d) from server "
             "%s", (int)body_len, connection_describe_peer(TO_CONN(conn)));
    consensus = body;
    sourcename = "downloaded";
}

if ((r=networkstatus_set_current_consensus(consensus,
                                           strlen(consensus), // <-- uses strlen, not body_len
                                           flavname, 0,
                                           conn->identity_digest))<0) {
```

### Attack Path

1. A malicious directory server sends a consensus response body containing
   an embedded NUL byte within the HTTP response body.
2. After decompression (if compressed), the body is stored with length
   `body_len`. However, `strlen(consensus)` would return a shorter length,
   stopping at the first NUL byte.
3. The truncated consensus would be passed to
   `networkstatus_set_current_consensus`, which would attempt to parse and
   verify it.

### Mitigating Factors

This is mitigated by multiple layers of defense:
- `tokenize_string` in `parsecommon.c:70-73` explicitly checks for
  embedded NUL characters when an end pointer is provided and rejects
  the input.
- The cryptographic signature over the consensus would not match the
  truncated document, causing signature verification failure.
- `connection_fetch_from_buf_http` NUL-terminates the body at position
  `body_len`, so `strlen(body) == body_len` in the absence of embedded NULs.

### Impact

Negligible in practice due to the multiple mitigating checks. The mismatch
between `strlen()` and `body_len` is a code-quality concern that could
theoretically become exploitable if the upstream mitigations were ever
weakened.

---

## Finding 5: Oversized Digest Buffer on Stack

**File**: `src/feature/dirparse/routerparse.c`  
**Lines**: 406, 1011  
**Severity**: Informational  
**Category**: Code quality

### Description

Both `router_parse_entry_from_string` and `extrainfo_parse_entry_from_string`
declare `char digest[128]` on the stack, but only use the first `DIGEST_LEN`
(20) bytes for SHA-1 digests. While not a vulnerability, the oversized buffer
wastes 108 bytes of stack space and could mask future bugs if code changes
assumed the buffer was sized to its declared length.

### Evidence

```c
// routerparse.c:406
char digest[128];
// ... later at line 471:
if (router_get_router_hash(s, end - s, digest) < 0) {
// router_get_router_hash computes SHA-1 (20 bytes) into 128-byte buffer

// routerparse.c:1011
char digest[128];
// ... later at line 1038:
if (router_get_extrainfo_hash(s, end-s, digest) < 0) {
```

---

## Finding 6: `check_signature_token` Uses Raw RSA Decryption for Verification

**File**: `src/feature/dirparse/sigcommon.c`  
**Lines**: 142–185  
**Severity**: Informational  
**Category**: Cryptographic implementation concern

### Description

The `check_signature_token` function verifies RSA signatures using a
"decrypt-and-compare" pattern via `crypto_pk_public_checksig`
(`RSA_public_decrypt` with `RSA_PKCS1_PADDING`). This approach recovers the
raw signed message and compares it byte-for-byte against the expected digest.

Historically, this verification pattern was vulnerable to Bleichenbacher-style
low-public-exponent signature forgery attacks (CVE-2006-4339). Modern OpenSSL
versions (1.1+) properly validate PKCS#1 v1.5 padding in `RSA_public_decrypt`
and reject trailing garbage bytes, mitigating this class of attack.

### Evidence

```c
// sigcommon.c:166-178
keysize = crypto_pk_keysize(pkey);
signed_digest = tor_malloc(keysize);
if (crypto_pk_public_checksig(pkey, signed_digest, keysize,
                              tok->object_body, tok->object_size)
    < digest_len) {
    // ...
    return -1;
}
if (! signed_digest_equals((const uint8_t *)digest,
                           (const uint8_t *)signed_digest, digest_len)) {
    // ...
    return -1;
}
```

The underlying implementation:

```c
// crypto_rsa_openssl.c:434-436
r = RSA_public_decrypt((int)fromlen,
                       (unsigned char*)from, (unsigned char*)to,
                       env->key, RSA_PKCS1_PADDING);
```

### Mitigating Factors

- Tor validates RSA public key exponents via
  `crypto_pk_public_exponent_ok()`, rejecting small exponents.
- Modern OpenSSL properly validates PKCS#1 v1.5 padding.
- The RSA signatures are a secondary verification layer; the primary
  signature chain uses Ed25519.

### Impact

No practical impact with modern OpenSSL. This is noted for awareness in case
Tor is built against older or alternative cryptographic backends.

---

## Summary Table

| # | Finding | File | Severity | Exploitable? |
|---|---------|------|----------|-------------|
| 1 | Fail-open on malformed `legacy-dir-key` | ns_parse.c:1444-1459 | Low-Medium | Only by compromised authority |
| 2 | Silent port parse failure in routerstatus | ns_parse.c:393-396 | Low | No (consensus-signed) |
| 3 | Non-fatal `extra-info-digest` validation | routerparse.c:924-941 | Low | Yes, by any relay operator |
| 4 | strlen vs body_len mismatch | dirclient.c:2295-2301 | Low | Mitigated by sig verification |
| 5 | Oversized stack buffer | routerparse.c:406,1011 | Informational | No |
| 6 | RSA decrypt-and-compare pattern | sigcommon.c:142-185 | Informational | No (modern OpenSSL) |

---

## Positive Observations

The following defensive measures were observed and contribute significantly
to the security of the parsing subsystem:

1. **Memory arena allocation** (`memarea_t`): Token data is allocated from
   arenas that are freed in bulk, preventing individual-token memory leaks
   on error paths.

2. **Token table validation**: The `tokenize_string` function enforces
   min/max argument counts, required/optional token presence, positional
   constraints, and annotation rules via declarative token tables.

3. **Object size limits**: `MAX_UNPARSED_OBJECT_SIZE` (128KB),
   `MAX_LINE_LENGTH` (128KB), `MAX_CERT_SIZE` (128KB), `MAX_DIR_DL_SIZE`
   (16MB), and `MAX_DIR_UL_SIZE` (16MB) limit resource consumption from
   malformed input.

4. **NUL byte rejection**: `tokenize_string` explicitly checks for and
   rejects embedded NUL characters in input with defined boundaries.

5. **Ed25519 batch signature verification**: Router descriptors verify
   three ed25519 signatures (identity cert, ntor cross-cert, descriptor
   signature) in a single batch call, ensuring all three are valid.

6. **Consensus signature threshold**: Consensus acceptance requires
   signatures from a majority of known directory authorities
   (`n_v3_authorities/2 + 1`), preventing any single-authority compromise
   from injecting a malicious consensus.

7. **Consensus diff integrity**: Applied consensus diffs are verified
   against SHA3-256 digests of both the input and output documents.
