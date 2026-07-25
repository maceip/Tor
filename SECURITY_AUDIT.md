# Security Audit: Circuit Padding, Cell Scheduling, and Buffer Management

**Scope:** `circuitpadding.c`, `circuitpadding_machines.c`, `scheduler*.c`, `buffers.c`, `circuitlist.c`, `circuitmux.c`, `circuituse.c`, `connection_edge.c`, `relay.c`, `entrynodes.c`, `sendme.c`, `circuitbuild.c`

**Methodology:** Manual source code review targeting integer overflow, buffer management errors, state machine bugs exploitable by malicious relay cells, resource exhaustion, missing bounds checks, race conditions in circuit lifecycle, and logic bypasses.

---

## Finding 1: Integer Overflow in Padding Rate Limit Bypass via Counter Scaling

**File:** `src/core/or/circuitpadding.c`, lines 1027–1035 and 1061–1068
**Severity:** Medium

### Description

The `padding_sent` and `nonpadding_sent` counters in `circpad_machine_runtime_t` are `uint16_t` (max 65535). When either reaches `UINT16_MAX`, both are halved (lines 1032–1034, 1065–1067). This scaling is performed independently in `circpad_machine_count_padding_sent()` and `circpad_machine_count_nonpadding_sent()`, meaning whichever counter hits the max triggers the halving of *both*.

### Attack Path

1. A malicious relay running a padding machine on a circuit sends a large number of non-padding cells to drive `nonpadding_sent` to `UINT16_MAX` first.
2. When `nonpadding_sent` hits `UINT16_MAX` (line 1065), both counters are halved. At this point, `padding_sent` has been halved prematurely, making the ratio `padding_sent / total` appear lower than reality.
3. The relay continues sending padding. The percent check on line 1390 (`(100 * padding_sent) / total_cells > max_padding_percent`) sees a ratio that is artificially depressed.
4. Repeating this cycle allows a relay-side machine to send more padding than the `max_padding_percent` limit intends to allow.

### Evidence

```c
// circuitpadding.c:1031-1035 (in circpad_machine_count_padding_sent)
mi->padding_sent++;
if (mi->padding_sent == UINT16_MAX) {
    mi->padding_sent /= 2;
    mi->nonpadding_sent /= 2;
}
```

```c
// circuitpadding.c:1064-1068 (in circpad_machine_count_nonpadding_sent)
mi->nonpadding_sent++;
if (mi->nonpadding_sent == UINT16_MAX) {
    mi->padding_sent /= 2;
    mi->nonpadding_sent /= 2;
}
```

```c
// circuitpadding.c:1387-1393 (the check being bypassed)
uint32_t total_cells = mi->padding_sent + mi->nonpadding_sent;
if ((100*(uint32_t)mi->padding_sent) / total_cells >
    machine->max_padding_percent) {
    return 1; // limit is reached. Stop.
}
```

The independent halving paths allow manipulating the ratio. A relay that controls when non-padding cells flow can systematically reduce the observed padding ratio by triggering halving at strategically chosen moments, allowing it to exceed the configured `max_padding_percent` cap over time.

### Impact

A malicious middle relay can send more padding than the protocol allows, increasing bandwidth consumption and potentially degrading circuit performance. This can be used for a low-grade denial of service against specific circuits or as part of a traffic analysis attack where excess padding helps identify or distinguish circuits.

---

## Finding 2: Integer Overflow in RTT-Shifted Histogram Bin Edge Addition

**File:** `src/core/or/circuitpadding.c`, lines 384–390
**Severity:** Medium

### Description

The function `circpad_histogram_bin_to_usec()` adds `rtt_add_usec` (a `uint32_t`) to `state->histogram_edges[bin]` (also `uint32_t`). There is no overflow check on this addition. If both values are large, the result wraps around, producing a bin edge value far smaller than intended.

### Attack Path

1. A malicious relay operating as an OR circuit endpoint manipulates network latency to inflate the RTT estimate. By delaying relay of cells from the exit back to the middle, the middle node's `rtt_estimate_usec` (set at line 1790) will increase.
2. With `rtt_estimate_usec` inflated close to `UINT32_MAX`, when combined with `histogram_edges[bin]` values that are already non-trivial (e.g., thousands of microseconds), the addition at line 390 wraps around.
3. This makes `circpad_histogram_bin_to_usec()` return a very small value. The sampling at line 685 (`crypto_fast_rng_uint64_range(bin_start, bin_end)`) then produces tiny delays.
4. The padding machine sends padding cells at a far higher rate than intended, as the bin start/end are wrapped to near-zero.

### Evidence

```c
// circuitpadding.c:390
return state->histogram_edges[bin] + rtt_add_usec;
```

Both `histogram_edges[bin]` and `rtt_add_usec` are `circpad_delay_t` (typedef `uint32_t`). No saturation or overflow check is performed. Contrast with `circpad_distribution_sample_iat_delay()` at lines 578–584 which *does* clamp at `CIRCPAD_DELAY_INFINITE`.

```c
// circuitpadding.c:1789-1793 (how rtt_estimate_usec is set)
if (mi->rtt_estimate_usec < (circpad_delay_t)rtt_time) {
    mi->rtt_estimate_usec = (circpad_delay_t)rtt_time;
} else {
    mi->rtt_estimate_usec += (circpad_delay_t)rtt_time;
    mi->rtt_estimate_usec /= 2;
}
```

While the RTT has a check against `INT32_MAX` at line 1776, this still allows `rtt_estimate_usec` to reach values near `INT32_MAX` (~2.1 billion usec), which when added to histogram edges, can overflow `uint32_t`.

### Impact

A malicious relay that can control network latency can cause the padding machine to send cells far more frequently than the histogram distribution specifies, increasing bandwidth utilization and circuit overhead. This could be exploited for targeted denial-of-service or circuit fingerprinting attacks.

---

## Finding 3: Padding Negotiation Machine Setup Without Rate Limiting Allows Resource Exhaustion

**File:** `src/core/or/circuitpadding.c`, lines 2970–3047 (specifically 3016–3030)
**Severity:** Medium

### Description

When a relay receives a `PADDING_NEGOTIATE` cell with `CIRCPAD_COMMAND_START`, it iterates over all registered `relay_padding_machines` and, upon finding a matching `machine_num`, immediately calls `circpad_setup_machine_on_circ()` to allocate and install a new `circpad_machine_runtime_t` on the circuit. There is no rate limiting on how frequently a client can send `PADDING_NEGOTIATE` `START` commands for different machine numbers.

### Attack Path

1. A malicious client opens many circuits to a target relay.
2. For each circuit, the client sends a `PADDING_NEGOTIATE` cell with `CIRCPAD_COMMAND_START`. This causes the relay to allocate a `circpad_machine_runtime_t` structure (including potential histogram allocation) and set up a timer.
3. The client then sends a `PADDING_NEGOTIATE` `STOP` for that machine, freeing it. Then sends another `START`, causing re-allocation.
4. With `CIRCPAD_MAX_MACHINES` (2) slots per circuit and thousands of circuits, the relay is forced to repeatedly allocate/free runtime structures and timers.
5. Each active machine also has an associated `tor_timer_t` that consumes event loop resources. The `circpad_max_circ_queued_cells` parameter (line 1342) defaults to `CIRCWINDOW_START_MAX` (1000) but can be set up to `50*CIRCWINDOW_START_MAX` (50,000) via consensus, meaning the relay can be forced to queue significant padding cells.

### Evidence

```c
// circuitpadding.c:3016-3030
} else if (negotiate->command == CIRCPAD_COMMAND_START) {
    SMARTLIST_FOREACH_BEGIN(relay_padding_machines,
                            const circpad_machine_spec_t *, m) {
      if (m->machine_num == negotiate->machine_type) {
        circpad_setup_machine_on_circ(circ, m);  // allocation happens here
        // ... no rate limiting or dedup check ...
        circpad_cell_event_nonpadding_received(circ);
        goto done;
      }
    } SMARTLIST_FOREACH_END(m);
}
```

```c
// circuitpadding.c:2500-2505 (setup does check for existing machine)
IF_BUG_ONCE(on_circ->padding_machine[machine->machine_index] != NULL) {
    return;
}
IF_BUG_ONCE(on_circ->padding_info[machine->machine_index] != NULL) {
    return;
}
```

The `IF_BUG_ONCE` guards prevent double-setup on the same index but don't prevent rapid STOP/START cycling.

### Impact

A client can cause memory and CPU resource exhaustion on a target relay through rapid machine cycling. The timer infrastructure adds event loop overhead proportional to the number of active machines across all circuits. While each individual machine is relatively lightweight, across thousands of circuits, this constitutes a viable low-bandwidth denial-of-service attack against relays.

---

## Finding 4: Use-After-Free Risk in Padding Callback After State Transition

**File:** `src/core/or/circuitpadding.c`, lines 1228–1288
**Severity:** Medium-High

### Description

In `circpad_send_padding_cell_for_callback()`, the function stores `mi->machine_index` and `mi->on_circ` at lines 1231–1232, then calls `circpad_cell_event_padding_sent()` at line 1275. This event processing function iterates over all active machines and can trigger state transitions via `circpad_machine_spec_transition()`. If a state transition leads to `CIRCPAD_STATE_END`, `circpad_machine_spec_transitioned_to_end()` is called (line 1659), which can call `circpad_circuit_machineinfo_free_idx()` (line 1580/1589), freeing `mi`.

After `circpad_cell_event_padding_sent()` returns, the code at line 1280 accesses `circ->padding_info[machine_idx]`. While it does check for NULL, the *original* `mi` pointer captured at line 1231 is potentially dangling.

### Attack Path

1. A malicious relay crafts padding conditions such that the padding machine's state transitions to `CIRCPAD_STATE_END` exactly when a padding cell is sent.
2. The `circpad_send_padding_cell_for_callback()` function is invoked by the timer callback.
3. `circpad_cell_event_padding_sent()` at line 1275 processes the padding-sent event across all machines, including the one that triggered the callback.
4. If the machine at `machine_idx` transitions to END and calls `circpad_machine_spec_transitioned_to_end()`, the `mi` is freed.
5. Post-callback code at line 1280 (`circ->padding_info[machine_idx] != NULL`) re-reads from the circuit structure. If a *new* machine has been installed at the same index between the free and the check (e.g., by `circpad_add_matching_machines` triggered as a side effect), the code would call `check_machine_token_supply` on the wrong machine's runtime.

### Evidence

```c
// circuitpadding.c:1228-1288
circpad_decision_t
circpad_send_padding_cell_for_callback(circpad_machine_runtime_t *mi)
{
    circuit_t *circ = mi->on_circ;       // captured pointer
    int machine_idx = mi->machine_index;  // captured index
    // ...
    circpad_cell_event_padding_sent(circ);  // may free mi via state transition
    // ...
    if (circ->padding_info[machine_idx] != NULL) {  // re-read from circuit
        if (state != circ->padding_info[machine_idx]->current_state)
            return CIRCPAD_STATE_CHANGED;
        else
            return check_machine_token_supply(circ->padding_info[machine_idx]);
    }
}
```

The pattern of capturing a pointer, calling a function that can free it, then using a re-read is a common source of use-after-free bugs. The existing NULL check mitigates the simplest case but does not protect against index reuse.

### Impact

If exploitable, this could lead to memory corruption (operating on freed or reallocated memory). On a relay, a malicious client could craft circuit conditions to trigger this race, potentially leading to a crash (denial of service) or, in extreme cases, controlled memory corruption.

---

## Finding 5: `circpad_circ_purpose_to_mask()` Shift Overflow for High Purpose Values

**File:** `src/core/or/circuitpadding.c`, lines 2116–2131
**Severity:** Low-Medium

### Description

The `circpad_circ_purpose_to_mask()` function converts a circuit purpose to a bitmask by shifting `1 << (circ_purpose - CIRCUIT_PURPOSE_OR_MAX_ - 1)`. The return type `circpad_purpose_mask_t` is `uint32_t`. If `circ_purpose - CIRCUIT_PURPOSE_OR_MAX_ - 1 >= 32`, the shift is undefined behavior in C. The BUG check on line 2125 uses `> 32` instead of `>= 32`, meaning a value of exactly 32 would pass the check but produce undefined behavior.

### Attack Path

1. If new circuit purposes are added to Tor that increase the range beyond 32 values past `CIRCUIT_PURPOSE_OR_MAX_`, the shift at line 2130 becomes undefined.
2. The BUG check on line 2125 uses `> 32` which is an off-by-one: shifting by exactly 32 bits is already undefined for a 32-bit integer.
3. On most architectures, `1 << 32` either returns 0 or 1 (wraps), meaning the purpose mask would be wrong.
4. A wrong purpose mask means padding machine conditions at `circpad_machine_conditions_apply()` would either incorrectly match or fail to match, potentially applying padding to circuits that shouldn't have it (or vice versa).

### Evidence

```c
// circuitpadding.c:2125-2130
if (BUG(circ_purpose - CIRCUIT_PURPOSE_OR_MAX_ - 1 > 32)) {
    return CIRCPAD_PURPOSE_ALL;
}
return 1 << (circ_purpose - CIRCUIT_PURPOSE_OR_MAX_ - 1);
```

The check should be `>= 32` to prevent undefined behavior, since shifting a 32-bit integer by 32 or more positions is UB per C99 6.5.7p3.

### Impact

Currently limited by the number of defined circuit purposes (which is less than 32). However, as new purposes are added (e.g., for conflux, new HS versions), this could be triggered, causing incorrect padding machine application. The immediate fix is changing `> 32` to `>= 32`.

---

## Finding 6: Missing Validation of `negotiate->machine_type` Against Relay Machine List Bounds

**File:** `src/core/or/circuitpadding.c`, lines 3016–3031
**Severity:** Low

### Description

When processing `CIRCPAD_COMMAND_START` in `circpad_handle_padding_negotiate()`, the code iterates through `relay_padding_machines` comparing each machine's `machine_num` to `negotiate->machine_type`. While this is functionally a linear search and doesn't directly cause an out-of-bounds access, there is no validation that `negotiate->machine_type` is within a reasonable range. The `machine_type` field comes directly from the untrusted `PADDING_NEGOTIATE` cell.

If no machine matches, the code falls through to `err:` (line 3033), which returns -1 and sends an error response. This is handled correctly. However, the `free_circ_machineinfos_with_machine_num()` call on the `STOP` path (line 2993) uses `negotiate->machine_type` directly as `machine_num` to search against installed machines—if a relay has machines with machine_num values set by `smartlist_len()` (line 145 of `circuitpadding_machines.c`), this relies on the machine numbering being dense and starting from 0.

### Evidence

```c
// circuitpadding.c:2991-2995
if (negotiate->command == CIRCPAD_COMMAND_STOP) {
    if (free_circ_machineinfos_with_machine_num(circ,
                negotiate->machine_type,
                negotiate->machine_ctr)) {
```

The `negotiate->machine_type` is an attacker-controlled value from the cell payload. While the search is safe (it compares against each machine's stored `machine_num`), the lack of bounds checking means processing effort is proportional to the number of machines and installed machineinfos.

### Impact

Low direct impact—no crash or memory corruption. However, a malicious client could send `PADDING_NEGOTIATE` cells with various `machine_type` values to probe which machines a relay supports, potentially fingerprinting relay software versions or configurations.

---

## Finding 7: `circpad_max_circ_queued_cells` Consensus Parameter Allows Excessive Queue Depth

**File:** `src/core/or/circuitpadding.c`, lines 1341–1343 and 1259
**Severity:** Low-Medium

### Description

The consensus parameter `circpad_max_circ_queued_cells` controls when the relay-side padding machine will suppress sending padding due to queue backpressure. It defaults to `CIRCWINDOW_START_MAX` (1000) but can be set as high as `50*CIRCWINDOW_START_MAX` (50,000) via the consensus (line 1343). The check at line 1259 compares the queue depth against this value before sending relay padding.

### Attack Path

1. A network adversary who controls a sufficient number of directory authorities (or can inject consensus parameters) sets `circpad_max_circ_queued_cells` to 50,000.
2. All relays in the network now allow padding machines to queue up to 50,000 cells per circuit before applying backpressure.
3. With cell size of 514 bytes, this is ~25 MB of queued padding per circuit. Across many circuits, this can exhaust relay memory.
4. Even without consensus control, if the default value is already too high for the relay's available memory, a client can cause memory pressure by opening circuits with active padding machines and then stalling the circuit (not reading).

### Evidence

```c
// circuitpadding.c:1341-1343
circpad_max_circ_queued_cells =
    networkstatus_get_param(ns, "circpad_max_circ_queued_cells",
       CIRCWINDOW_START_MAX, 0, 50*CIRCWINDOW_START_MAX);
```

```c
// circuitpadding.c:1259
if (TO_OR_CIRCUIT(circ)->p_chan_cells.n <= circpad_max_circ_queued_cells) {
    // send padding
}
```

The upper bound of `50*CIRCWINDOW_START_MAX` (50,000 cells) per circuit is very generous. The `append_cell_to_circuit_queue` function (relay.c:3384) has its own queue limit, but the padding-specific check at line 1259 is separate and uses a different, potentially much larger, threshold.

### Impact

Under adversarial consensus conditions, this enables memory exhaustion attacks on relays. Under normal conditions, the default value of 1000 is reasonable but the maximum of 50,000 provides significant attack surface if consensus parameters can be manipulated.

---

## Non-Findings / Areas of Adequate Defense

The following areas were reviewed and found to have adequate protections:

1. **SENDME flow control (sendme.c):** The `package_window` overflow checks at lines 545–551 and 559–565 correctly prevent window inflation attacks. The `CIRCWINDOW_START_MAX` cap and the v1 digest authentication prevent unbounded SENDME acceptance.

2. **Buffer management (buffers.c):** The buffer implementation uses `BUF_MAX_LEN` checks consistently (lines 533–536 in `buf_add`, lines 663–666 in `buf_move_to_buf`). Chunk allocation uses `tor_malloc` which aborts on failure, preventing NULL dereference. The sentinel mechanism catches buffer overruns in debug builds.

3. **Circuit cell queue limits (relay.c):** The `append_cell_to_circuit_queue` function enforces `max_queue_size` at line 3384, which provides a hard limit on queue depth regardless of padding behavior.

4. **Guard selection (entrynodes.c):** The `entry_guard_pick_for_circuit` function properly applies restrictions, filters, and priority ordering. The `entry_guard_obeys_restriction` check at line 1812 prevents exit-as-guard attacks.

5. **RELAY_EARLY enforcement (relay.c):** The check at lines 1843–1860 correctly rejects non-RELAY_EARLY extend cells, preventing circuit extension attacks.

---

## Recommendations

1. **Finding 1:** Use a single combined counter or atomic scaling operation to prevent ratio manipulation during halving.
2. **Finding 2:** Add saturating addition in `circpad_histogram_bin_to_usec()`: cap the result at `CIRCPAD_DELAY_INFINITE - 1` instead of allowing wrapping.
3. **Finding 3:** Add a per-circuit rate limit for `PADDING_NEGOTIATE` processing, e.g., at most one START per machine index per second.
4. **Finding 4:** After `circpad_cell_event_padding_sent()`, re-validate that `circ->padding_info[machine_idx]` still points to the same `mi` (by comparing the `machine_ctr` value), or restructure to not hold `mi` across the event call.
5. **Finding 5:** Change `> 32` to `>= 32` at line 2125 (or use `>= sizeof(circpad_purpose_mask_t)*8`).
6. **Finding 7:** Reduce the maximum for `circpad_max_circ_queued_cells` from `50*CIRCWINDOW_START_MAX` to a more conservative value like `5*CIRCWINDOW_START_MAX`.
