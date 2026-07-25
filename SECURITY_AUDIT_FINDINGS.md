# Tor Security Audit Findings

**Audit Date:** July 25, 2026  
**Scope:** Less-explored areas of the Tor codebase  
**Methodology:** Manual source code review with data flow tracing

---

## FINDING 1: Integer Truncation in Descriptor Age Comparison Enables Cache Poisoning

**Severity:** HIGH  
**File:** `src/feature/nodelist/routerlist.c`  
**Lines:** 222–227

### Description

The function `compare_signed_descriptors_by_age_()` compares descriptor ages by casting the difference of two `time_t` values to `int`:

```c
static int
compare_signed_descriptors_by_age_(const void **_a, const void **_b)
{
  const signed_descriptor_t *r1 = *_a, *r2 = *_b;
  return (int)(r1->published_on - r2->published_on);
}
```

On platforms where `time_t` is 64-bit (which is most modern systems), the difference between two `time_t` values can exceed `INT_MAX` (2,147,483,647 seconds ≈ 68 years). If an attacker crafts a router descriptor with a `published_on` time far in the future or past (the parser at `routerparse.c:601` uses `parse_iso_time()` which accepts any valid date), the subtraction can overflow when cast to `int`, causing the sort comparator to return an incorrect sign.

The same pattern appears again at **line 1789**:
```c
return (int)(r1->published_on - r2->published_on);
```

And at **line 1863**:
```c
lifespans[i-lo].duration = (int)(r_next->published_on - r->published_on);
```

### Attack Path

1. Attacker operates a relay or authority and publishes a descriptor with `published_on` set to a time far in the future (e.g., year 2200).
2. When a directory cache stores and rebuilds its descriptor cache (`router_rebuild_store()` at line 295 calls `smartlist_sort` with this comparator), the incorrect sort order causes descriptors to be stored in the wrong position.
3. This corrupts the on-disk descriptor cache layout, since `saved_offset` values at lines 354–365 depend on the order being correct.
4. When descriptors are read back from the mmap'd cache, the wrong content is returned for descriptor lookups (`signed_descriptor_get_body_impl()` at lines 847–849), potentially causing signature verification to succeed on the wrong descriptor body.

### Evidence

- `signed_descriptor_t.published_on` is `time_t` (64-bit on modern systems): `src/feature/nodelist/signed_descriptor_st.h:33`
- The comparator is used in `smartlist_sort()` at line 295 which is called from `router_rebuild_store()`.
- After sorting, offsets are calculated sequentially at line 363: `offset += sd->signed_descriptor_len + sd->annotations_len;`
- A misordering causes descriptor body pointers to become misaligned with their metadata.

---

## FINDING 2: Wildcard Address Mapping Bypass via Exact-Match Priority Inversion

**Severity:** MEDIUM  
**File:** `src/feature/client/addressmap.c`  
**Lines:** 382–495

### Description

The `addressmap_rewrite()` function implements a rewriting loop that first checks for an exact match, then falls back to wildcard (superdomain) matching. However, a subtle bypass exists in the wildcard matching logic in `addressmap_match_superdomains()` (lines 348–366):

```c
static addressmap_entry_t *
addressmap_match_superdomains(char *address)
{
  addressmap_entry_t *val;
  char *cp;
  cp = address;
  while ((cp = strchr(cp, '.'))) {
    val = strmap_get_lc(addressmap, cp+1);
    if (val && val->src_wildcard) {
      if (val->dst_wildcard)
        *cp = '\0';   // <-- Modifies address in place!
      return val;
    }
    ++cp;
  }
  return NULL;
}
```

When `dst_wildcard` is true, the function **truncates** the address in-place by setting `*cp = '\0'`. This truncated address is then used in the rewrite loop at lines 461–463:

```c
if (ent->dst_wildcard && !exact_match) {
  strlcat(address, ".", maxlen);
  strlcat(address, ent->new_address, maxlen);
}
```

The issue: if a controller or torrc has set up a wildcard mapping like `*.example.com -> *.evil.com`, and the user visits `sensitive.example.com`, the address gets rewritten to `sensitive.evil.com`. But if the user visits a deeply nested subdomain like `a.b.c.d.example.com`, the wildcard match against `example.com` truncates the address to `a.b.c.d` and rewrites it to `a.b.c.d.evil.com`.

The critical issue is that the loop runs up to 16 times (line 397), and after the first wildcard rewrite, the truncated+rewritten address can match *different* addressmap entries in subsequent iterations, potentially bypassing security policies. An attacker who controls DNS responses could exploit this by crafting subdomain names that, after truncation, match other addressmap entries.

### Attack Path

1. User has a MapAddress configuration: `*.blocked.com -> *.safe.com` (to redirect all traffic for blocked.com to safe.com).
2. User also has a TrackHostExits entry or DNS cache entry that maps `safe.com` to a specific exit.
3. Attacker controls the DNS response and returns a hostname like `EVIL.blocked.com` where `EVIL` after truncation and concatenation with `.safe.com` creates `EVIL.safe.com`.
4. If `EVIL.safe.com` matches another addressmap entry (e.g., via a second wildcard rule), the address can be redirected to a completely different destination.
5. The 16-iteration loop provides ample room for chained rewrites.

### Evidence

- In-place modification at line 360: `*cp = '\0'`
- Chained rewrites up to 16 times at line 397
- No validation that the address remains in the expected domain after rewrite

---

## FINDING 3: EWMA Scale Factor Integer Overflow in Tick Difference Calculation

**Severity:** MEDIUM  
**File:** `src/core/or/circuitmux_ewma.c`  
**Lines:** 630–636

### Description

The `get_scale_factor()` function computes the EWMA scaling factor based on the difference between ticks:

```c
static inline double
get_scale_factor(unsigned from_tick, unsigned to_tick)
{
  /* This math can wrap around, but that's okay: unsigned overflow is
     well-defined */
  int diff = (int)(to_tick - from_tick);
  return pow(ewma_scale_factor, diff);
}
```

The code acknowledges that unsigned subtraction can wrap, but then casts the result to a **signed** `int`. When `to_tick < from_tick` (e.g., due to the unsigned wraparound of `current_tick_num`), the cast to `int` produces a large negative value.

With `ewma_scale_factor` typically near 0.1, `pow(0.1, -large_number)` produces an astronomically large or infinite `double` value. This is then multiplied against `cell_count` at line 644:

```c
ewma->cell_count *= factor;
```

This can set `cell_count` to `+inf` or an astronomically large value, which would permanently push the circuit to the bottom of the priority queue (since the EWMA comparator at lines 448–458 compares cell counts). The circuit would then never be selected for transmission, effectively denying service to traffic on that circuit.

The tick counter wraps relatively easily because at line 513, `current_tick_num` is initialized from random bytes:
```c
crypto_rand((char*)&current_tick_num, sizeof(current_tick_num));
```

If it starts near `UINT_MAX`, a wrap will occur shortly after startup. The tick number is also only 32 bits (line 142: `static unsigned current_tick_num`), so a relay running for ~1.36 years with 10-second ticks would wrap even without the random initialization.

### Attack Path

1. A relay starts with `current_tick_num` initialized to a value near `UINT_MAX`.
2. Shortly after startup, the tick counter wraps to 0.
3. A circuit that was created before the wrap has `last_adjusted_tick` near `UINT_MAX`.
4. `get_scale_factor(UINT_MAX-1, 2)` computes `diff = (int)(2 - (UINT_MAX-1)) = (int)(3)` — in this case it works, but `get_scale_factor(2, UINT_MAX-1)` computes `diff = (int)(UINT_MAX - 3)` which is a large negative number.
5. This large negative exponent produces `pow(0.1, -4294967293) = pow(10, 4294967293) = +inf`.
6. Any circuit with `cell_count = +inf` is permanently starved of bandwidth.

### Evidence

- Random tick initialization at line 513
- Cast from unsigned to int at line 634
- No clamp on the `diff` value before `pow()`
- `ewma_scale_factor` is typically < 1.0, so negative exponents cause explosive growth

---

## FINDING 4: NETINFO Cell Time Skew Manipulation for Relay Address Injection

**Severity:** MEDIUM  
**File:** `src/core/or/channeltls.c`  
**Lines:** 1839–1936

### Description

In `channel_tls_process_netinfo_cell()`, the NETINFO cell's timestamp is used to compute `apparent_skew`, but only if the cell arrived within 180 seconds of when we sent our VERSIONS cell:

```c
if ((now - chan->conn->handshake_state->sent_versions_at) < 180) {
  apparent_skew = now - timestamp;
}
```

However, the NETINFO cell also contains the peer's claim of "our address" (`my_apparent_addr`). This address is accepted and acted upon with minimal validation:

1. At line 1857, it's used to set `is_canonical_to_peer` if it matches our configured address.
2. At line 1871, it's copied into `addr_according_to_peer`.
3. At line 1935, it's passed to `relay_address_new_suggestion()` which can influence the relay's self-reported address.

The `n_other_addrs` field (line 1875) is iterated and any address that matches the connection's address causes the connection to be marked canonical (line 1898). A malicious peer can include arbitrary addresses in the NETINFO cell's "my addresses" list. If they include the victim relay's address, the connection will be marked canonical, which affects routing decisions.

More critically, `relay_address_new_suggestion()` at line 1935 can cause a relay to update its own address based on what a peer claims it is. An attacker connecting to a relay could suggest a false address, potentially causing the relay to advertise an incorrect address in its next descriptor publication.

### Attack Path

1. Attacker connects to a target relay.
2. During the V3 handshake, the attacker sends a NETINFO cell claiming the relay's address is an IP the attacker controls.
3. `relay_address_new_suggestion()` is called with this attacker-controlled address.
4. If the relay has not previously resolved its address (e.g., it relies on this mechanism), it may adopt the attacker's suggestion.
5. The relay publishes a descriptor with the wrong address, causing all traffic to be routed to the attacker's IP.

### Evidence

- No authentication of the NETINFO cell contents beyond the TLS connection
- `relay_address_new_suggestion()` called at line 1935 with peer-supplied data
- `connection_or_set_canonical()` called at line 1898 based on peer-claimed addresses

---

## FINDING 5: Router Descriptor Bandwidth Values Stored as Signed Int Despite Unsigned Semantics

**Severity:** MEDIUM  
**File:** `src/feature/dirparse/routerparse.c`  
**Lines:** 549–570

### Description

The bandwidth values in router descriptors are parsed and stored as `int` (signed), but they represent inherently unsigned quantities:

```c
tok = find_by_keyword(tokens, K_BANDWIDTH);
tor_assert(tok->n_args >= 3);
router->bandwidthrate = (int)
  tor_parse_long(tok->args[0],10,1,INT_MAX,&ok,NULL);
// ...
router->bandwidthburst =
  (int) tor_parse_long(tok->args[1],10,0,INT_MAX,&ok,NULL);
// ...
router->bandwidthcapacity = (int)
  tor_parse_long(tok->args[2],10,0,INT_MAX,&ok,NULL);
```

While the parsing itself bounds the values to `[0, INT_MAX]`, these are stored in `int` fields but later compared with and assigned to `uint32_t` variables (e.g., in `router_get_advertised_bandwidth()` at lines 644–650 and `router_get_advertised_bandwidth_capped()` at lines 658–667, which both return `uint32_t`).

The mismatch between signed storage and unsigned use could be exploited if any code path modifies these values after parsing, or if a descriptor is crafted such that downstream arithmetic using these signed values and unsigned operands produces unexpected results through implicit sign extension.

Additionally, `bandwidthrate` is validated to be at least 1 (`tor_parse_long(tok->args[0],10,1,...)`), but `bandwidthburst` and `bandwidthcapacity` can be 0. A relay advertising `bandwidthcapacity = 0` would cause `router_get_advertised_bandwidth()` to return 0, which when used in bandwidth-weighted path selection could lead to division by zero or zero-probability selection in some consensus weight calculations.

### Evidence

- `routerinfo_t.bandwidthrate` declared as `int` in `routerinfo_st.h`
- Return type `uint32_t` at line 644
- No validation that bandwidth values form a self-consistent set (e.g., burst >= rate)

---

## FINDING 6: Circuit Build Times State File Parsing Allows Heap Overflow via Corrupted TotalBuildTimes

**Severity:** HIGH  
**File:** `src/core/or/circuitstats.c`  
**Lines:** 1005–1098

### Description

The `circuit_build_times_parse_state()` function allocates a buffer based on `state->TotalBuildTimes`:

```c
loaded_times = tor_calloc(state->TotalBuildTimes, sizeof(build_time_t));
```

Then it fills this buffer in a loop:

```c
for (k = 0; k < count; k++) {
  loaded_times[loaded_cnt++] = ms;
}
```

There is a bounds check at line 1074:
```c
if (loaded_cnt+count+ (unsigned)state->CircuitBuildAbandonedCount
    > (unsigned) state->TotalBuildTimes) {
```

However, this check has a subtle issue: `state->TotalBuildTimes` is parsed from the state file as an `int` (from `or_state_st.h`). The allocation uses this value directly. If an attacker can corrupt the state file (e.g., via a filesystem vulnerability or if the DataDirectory is on a shared filesystem), they could set `TotalBuildTimes` to a small value while including many histogram entries.

More importantly, at line 1096:
```c
for (i=0; i < state->CircuitBuildAbandonedCount; i++) {
  loaded_times[loaded_cnt++] = CBT_BUILD_ABANDONED;
}
```

This loop is OUTSIDE the bounds-check loop at line 1074. The bounds check at 1074 does account for `CircuitBuildAbandonedCount`, but only inside the bin-parsing loop. After the bin-parsing loop ends (due to the break at line 1080), the abandoned-count loop at 1096 still runs. If the bin-parsing terminated early due to the bounds check, `loaded_cnt` could be less than expected, but the abandoned count loop would still attempt to write `CircuitBuildAbandonedCount` entries.

Consider: `TotalBuildTimes = 100`, histogram entries total = 90, `CircuitBuildAbandonedCount = 50`. The bounds check at line 1074 stops the histogram at count 50 (when `loaded_cnt + count + 50 > 100`). Then the abandoned count loop writes 50 more, making `loaded_cnt = 100`. This is fine. But if `TotalBuildTimes = 10`, histogram has 0 entries, and `CircuitBuildAbandonedCount = 50`: allocation is 10 entries, bounds check loop doesn't fire (no histogram lines), then the abandoned loop writes 50 entries into a 10-element buffer.

The BUG check at line 1025 catches `TotalBuildTimes <= 0 && CircuitBuildAbandonedCount > 0`, but NOT `TotalBuildTimes > 0 && CircuitBuildAbandonedCount > TotalBuildTimes`.

### Attack Path

1. Attacker gains write access to the Tor state file (e.g., through a local privilege escalation, symlink attack on the DataDirectory, or social engineering).
2. Sets `TotalBuildTimes = 1` and `CircuitBuildAbandonedCount = 10000`.
3. On next Tor startup, `tor_calloc(1, sizeof(build_time_t))` allocates a tiny buffer.
4. The BUG check at line 1025 passes since `TotalBuildTimes > 0`.
5. The loop at line 1096 writes 10000 entries past the end of the buffer.
6. This is a heap buffer overflow that can be leveraged for code execution.

### Evidence

- Allocation at line 1034: `tor_calloc(state->TotalBuildTimes, sizeof(build_time_t))`
- Missing bounds check: `CircuitBuildAbandonedCount` not validated against `TotalBuildTimes` before the abandoned-count loop
- The BUG check at 1025 only checks `TotalBuildTimes <= 0`, not `< CircuitBuildAbandonedCount`

---

## FINDING 7: Descriptor Published Time Not Bounded Allows Future-Dated Descriptor Injection

**Severity:** MEDIUM  
**File:** `src/feature/dirparse/routerparse.c`  
**Lines:** 599–602, and `src/feature/nodelist/routerlist.c` lines 1578–1755

### Description

When parsing a router descriptor, the `published` time is parsed but NOT validated against the current time:

```c
tok = find_by_keyword(tokens, K_PUBLISHED);
tor_assert(tok->n_args == 1);
if (parse_iso_time(tok->args[0], &router->cache_info.published_on) < 0)
  goto err;
```

There is no check like `if (router->cache_info.published_on > now + SOME_THRESHOLD) goto err;`. A descriptor with `published` set to a far-future date would be accepted.

In `router_add_to_routerlist()` (routerlist.c:1578), the decision to replace an old router with a new one uses `published_on` for comparison at line 1712:

```c
if (!in_consensus && (router->cache_info.published_on <=
                      old_router->cache_info.published_on)) {
  /* Same key, but old. ... */
  return ROUTER_IS_ALREADY_KNOWN;
}
```

A future-dated descriptor would always win this comparison and replace any existing descriptor for the same identity. Once installed, it would be very difficult to replace with a legitimate descriptor, since any real descriptor would have an earlier `published_on` date.

The `OLD_ROUTER_DESC_MAX_AGE` check at line 1741 only catches descriptors that are too OLD, not too NEW:
```c
if (!in_consensus && from_cache &&
    router_descriptor_is_older_than(router, OLD_ROUTER_DESC_MAX_AGE)) {
```

### Attack Path

1. Attacker compromises a relay's signing key (or is the relay operator).
2. Publishes a descriptor with `published` set to year 2099.
3. This descriptor replaces any existing descriptor for that identity.
4. If the relay's real operator tries to publish a new, legitimate descriptor, it will be rejected as "older" than the future-dated one.
5. The attacker's descriptor persists indefinitely, allowing them to advertise false capabilities, addresses, or keys.

### Evidence

- No upper bound on `published_on` in `router_parse_entry_from_string()` (routerparse.c:599-602)
- `router_add_to_routerlist()` uses `published_on` comparison at routerlist.c:1712-1713
- `cert_expiration_time` is checked at line 1601 but `published_on` is not

---

## Summary

| # | Finding | Severity | File(s) | Type |
|---|---------|----------|---------|------|
| 1 | Integer truncation in descriptor age comparison | HIGH | routerlist.c:226 | Integer overflow / cache corruption |
| 2 | Wildcard address mapping bypass via chained rewrites | MEDIUM | addressmap.c:360 | Logic bypass |
| 3 | EWMA scale factor overflow via tick wraparound | MEDIUM | circuitmux_ewma.c:634 | Integer overflow / DoS |
| 4 | NETINFO cell address injection for relay address manipulation | MEDIUM | channeltls.c:1935 | Input validation |
| 5 | Signed/unsigned bandwidth mismatch with zero-capacity risk | MEDIUM | routerparse.c:551-570 | Type confusion |
| 6 | State file CircuitBuildAbandonedCount heap overflow | HIGH | circuitstats.c:1034,1096 | Heap overflow |
| 7 | Future-dated descriptor injection | MEDIUM | routerparse.c:599, routerlist.c:1712 | Logic bypass |
