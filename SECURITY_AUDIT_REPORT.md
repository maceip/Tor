# Tor Security Audit Report: Configuration Parsing, Control Port, and Pluggable Transports

**Date:** 2026-07-25
**Scope:** Configuration parsing, control port command handling, pluggable transport management
**Auditor:** Automated Code Audit

---

## Executive Summary

This audit reviewed configuration parsing, control port command handling, and pluggable transport management in the Tor codebase. The analysis focused on command injection, path traversal, information disclosure, memory corruption, process injection, missing authorization checks, integer overflow, and HTTP request smuggling.

The control port requires authentication before accepting most commands, which substantially limits the pre-auth attack surface. The audit identified findings that represent **escalation beyond expected control port access** or design-level concerns that merit attention.

---

## Finding 1: LOADCONF Processes `%include` Directives — Arbitrary File Read via Path Traversal

**Severity:** Medium (requires authenticated control port access)
**File:** `src/feature/control/control_cmd.c`, lines 337–376; `src/app/config/config.c`, lines 4694–4717; `src/lib/fs/conffile.c`, lines 48–55
**CWE:** CWE-22 (Path Traversal), CWE-98 (Improper Control of Filename for Include)

### Description

The `LOADCONF` control port command passes user-supplied configuration text to `options_init_from_string()`, which calls `config_get_lines_include()` — a function that **processes `%include` directives**, reading arbitrary files from the filesystem.

### Attack Path

1. An attacker with authenticated control port access sends:
   ```
   +LOADCONF
   %include /etc/shadow
   .
   ```
2. `handle_control_loadconf()` at line 343 passes `args->cmddata` directly to `options_init_from_string()`.
3. `options_init_from_string()` at line 4701 calls `config_get_lines_include()` with `allow_include=1`.
4. `config_get_lines_include()` in conffile.c calls `config_process_include()`, which reads the specified file from disk.
5. The file contents are parsed as configuration key-value pairs. If parsing fails, the error message returned via the control port may leak portions of the file content.
6. Even if the content doesn't parse as valid torrc lines, the file is still opened and read from disk, enabling TOCTOU-based file existence probes.

### Evidence

```c
// control_cmd.c:343 — cmddata goes directly to options_init_from_string
retval = options_init_from_string(NULL, args->cmddata,
                                  CMD_RUN_TOR, NULL, &errstring);

// config.c:4701 — %include is enabled
retval = config_get_lines_include(body, &cl, 1,
                                  body == cf ? &cf_has_include : NULL,
                                  opened_files);
```

### Impact

An authenticated controller can read arbitrary files the Tor process has read access to. While this requires authentication, the control port is designed for configuration management — not arbitrary filesystem access. This escalates the privilege of a controller beyond its intended scope. This is particularly impactful when the control port is exposed to a less-trusted component (e.g., Tor Browser's controller, a third-party application).

### Contrast with SETCONF

The `SETCONF` command uses `config_get_lines()` (not `config_get_lines_include()`), which passes `allow_include=0` and does NOT process `%include`. This inconsistency suggests the LOADCONF path was not intentionally designed to allow `%include`.

---

## Finding 2: Missing `goto err` in ONION_CLIENT_AUTH_ADD — Oversized ClientName Accepted

**Severity:** Low
**File:** `src/feature/control/control_hs.c`, lines 137–143
**CWE:** CWE-20 (Improper Input Validation)

### Description

When the `ClientName` keyword exceeds `REND_CLIENTNAME_MAX_LEN` characters, the code sends an error reply (line 139–140) but does **not** jump to the error label. Execution continues, and the oversized client name is still stored and used.

### Evidence

```c
// control_hs.c:137-143
if (!strcasecmp(line->key, "ClientName")) {
  if (strlen(line->value) > REND_CLIENTNAME_MAX_LEN) {
    control_printf_endreply(conn, 512, "ClientName longer than %d chars",
                            REND_CLIENTNAME_MAX_LEN);
    // BUG: Missing "goto err;" here!
  }
  creds->client_name = tor_strdup(line->value);  // Proceeds despite error
}
```

### Attack Path

1. Authenticated controller sends: `ONION_CLIENT_AUTH_ADD <addr> x25519:<key> ClientName=<very_long_name>`
2. The controller receives a 512 error response.
3. However, processing continues — `creds->client_name` is set to the oversized name.
4. The credentials (with oversized name) are passed to `hs_client_register_auth_credentials()` at line 148.
5. The credential is registered successfully and a 250/251/252 success reply is sent — a **second** reply on the same command, which violates the control protocol.

### Impact

- **Protocol violation:** Two reply lines are sent for one command (the 512 error, then a 250/251/252 success), which could confuse controller clients.
- **Validation bypass:** The length check is effectively a no-op; the oversized ClientName is stored regardless.
- While `ClientName` is primarily used for logging/display, the unchecked length could cause issues in downstream storage or display routines.

---

## Finding 3: PROTOCOLINFO Leaks Cookie File Absolute Path Pre-Authentication

**Severity:** Low (information disclosure, by design but noteworthy)
**File:** `src/feature/control/control_cmd.c`, lines 1275–1306
**CWE:** CWE-200 (Information Exposure)

### Description

The `PROTOCOLINFO` command is available **before authentication** (it is one of the valid initial commands). When cookie authentication is enabled, it returns the **absolute filesystem path** to the cookie file.

### Evidence

```c
// control_cmd.c:1276-1289
static char *
get_esc_cfile(const or_options_t *options)
{
  if (!options->CookieAuthentication)
    return NULL;

  cfile = get_controller_cookie_file_name();
  abs_cfile = make_path_absolute(cfile);  // Absolute path!
  esc_cfile = esc_for_log(abs_cfile);
  // ...
  return esc_cfile;
}

// Used pre-auth:
// control_cmd.c:1298-1302
add_authmethods(smartlist_t *reply) {
  char *esc_cfile = get_esc_cfile(options);
  control_reply_append_kv(reply, "COOKIEFILE", esc_cfile);
}
```

### Attack Path

1. Unauthenticated connection to control port.
2. Send `PROTOCOLINFO 1`.
3. Response includes: `AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/home/user/.tor/control_auth_cookie"`

### Impact

This reveals the absolute path to Tor's data directory structure to an unauthenticated client. While this is behavior specified in the control-spec, it reveals:
- The user's home directory path (username)
- The Tor data directory location
- Confirmation that Tor is running with cookie authentication

Note: This is **by design** per `control-spec.txt` section 3.21. However, it is worth noting in a security context that an unauthenticated attacker can learn filesystem layout information. The `have_sent_protocolinfo` flag (line 1317) limits this to one disclosure per connection.

---

## Finding 4: PROTOCOLINFO Also Leaks Tor Version Pre-Authentication

**Severity:** Informational
**File:** `src/feature/control/control_cmd.c`, lines 1338–1339
**CWE:** CWE-200 (Information Exposure)

### Description

The `PROTOCOLINFO` command, available pre-authentication, also includes the exact Tor version string.

### Evidence

```c
// control_cmd.c:1338-1339
control_reply_add_str(reply, 250, "VERSION");
control_reply_append_kv(reply, "Tor", escaped(VERSION));
```

### Attack Path

1. Unauthenticated connection to control port.
2. Send `PROTOCOLINFO 1`.
3. Response includes: `VERSION Tor="0.4.8.x"` (exact version).

### Impact

An attacker connecting to the control port can determine the exact Tor version without authenticating. This aids in fingerprinting for known CVEs. Like Finding 3, this is **by design** per the control spec, but represents a pre-auth information leak.

---

## Finding 5: Integer Truncation in Control Connection Command Length Tracking

**Severity:** Low (theoretical, mitigated by MAX_COMMAND_LINE_LENGTH)
**File:** `src/feature/control/control.c`, line 469; `src/feature/control/control_connection_st.h`, lines 42–44
**CWE:** CWE-681 (Incorrect Conversion between Numeric Types)

### Description

`incoming_cmd_cur_len` is declared as `uint32_t`, but `data_len` is `size_t` (64-bit on LP64 systems). The addition on line 469 truncates `data_len` to `int` via cast.

### Evidence

```c
// control_connection_st.h:42-44
uint32_t incoming_cmd_len;
uint32_t incoming_cmd_cur_len;

// control.c:469
conn->incoming_cmd_cur_len += (int)data_len;
```

The cast to `int` could theoretically produce a negative value if `data_len > INT_MAX`, which when added to `incoming_cmd_cur_len` would cause underflow. However, the `MAX_COMMAND_LINE_LENGTH` check at line 454 (1MB limit) and the `data_len >= UINT32_MAX` check at line 521 mitigate this in practice.

### Impact

Theoretical. The 1MB maximum command length prevents `data_len` from ever approaching `INT_MAX`. However, the unnecessary cast to `int` is a code quality issue that could become exploitable if the size limit were ever increased.

---

## Finding 6: GETINFO `config-text` Exposes Full Running Configuration

**Severity:** Medium (requires authenticated control port access)
**File:** `src/feature/control/control_getinfo.c`, lines 100–101
**CWE:** CWE-200 (Information Exposure)

### Description

The `GETINFO config-text` command returns the complete current configuration as a string, including potentially sensitive values like `HashedControlPassword`, bridge addresses, hidden service directories, and other security-critical settings.

### Evidence

```c
// control_getinfo.c:100-101
} else if (!strcmp(question, "config-text")) {
  *answer = options_dump(get_options(), OPTIONS_DUMP_MINIMAL);
```

### Attack Path

1. An authenticated controller (even one with limited intended scope) sends: `GETINFO config-text`
2. The response includes the full configuration with OPTIONS_DUMP_MINIMAL, which includes all non-default settings.

### Impact

While this requires authentication, a compromised controller application (e.g., a Tor Browser extension) could use this to exfiltrate:
- Bridge configurations and addresses
- Hidden service private directory paths
- Proxy credentials
- Other sensitive operational parameters

This is a privilege escalation concern in multi-component architectures where the controller may have a narrower intended trust scope than full torrc access.

---

## Finding 7: GETINFO Exposes Process Metadata (PID, UID, Username)

**Severity:** Low (requires authenticated control port access)
**File:** `src/feature/control/control_getinfo.c`, lines 157–186
**CWE:** CWE-200 (Information Exposure)

### Description

The `GETINFO` command exposes several process-level details:

### Evidence

```c
// control_getinfo.c:157-186
} else if (!strcmp(question, "process/pid")) {
    myPid = getpid();
    tor_asprintf(answer, "%d", myPid);
} else if (!strcmp(question, "process/uid")) {
    int myUid = geteuid();
    tor_asprintf(answer, "%d", myUid);
} else if (!strcmp(question, "process/user")) {
    const struct passwd *myPwEntry = tor_getpwuid(myUid);
    if (myPwEntry) {
      *answer = tor_strdup(myPwEntry->pw_name);
    }
```

### Impact

An authenticated controller can learn the PID (useful for targeted signals), UID, and username of the Tor process, which facilitates further privilege escalation if combined with other vulnerabilities.

---

## Areas Reviewed Without Significant Findings

### HTTP Parsing (`proto_http.c`)
- `buf_http_find_content_length()` properly validates Content-Length using `tor_parse_uint64` with an `INT_MAX` upper bound.
- Header/body length checks prevent oversized allocations.
- No HTTP request smuggling vectors were identified; the parser handles exactly one request at a time with clear content-length semantics.

### KV Line Parsing (`kvline.c`)
- `kvline_parse()` handles quoted strings safely via `unescape_string()` with NUL-byte checks.
- Empty keys are rejected.
- The round-trip check `kvline_can_encode_lines()` prevents data that can't be re-encoded.

### Config Line Parsing (`confline.c`)
- `%include` recursion is bounded by `MAX_INCLUDE_RECURSION_LEVEL`.
- `parse_config_line_from_str_verbose()` handles quoted strings, continuations, and comments correctly.

### `write_escaped_data` / `read_escaped_data` (`control_proto.c`)
- `write_escaped_data()` has proper overflow checking: `tor_assert(len < SIZE_MAX - 9)` and `SIZE_T_CEILING` check.
- `read_escaped_data()` allocates `len+1` which is always sufficient since output ≤ input.

### SETCONF / RESETCONF
- Uses `config_get_lines()` (not `config_get_lines_include()`), so `%include` is not processed.
- Input goes through `options_trial_assign()` → `config_assign()` → `options_validate_and_set()`, which performs comprehensive validation.

### Transport Process Spawning (`transports.c`)
- Transport names are validated with `string_is_C_identifier()`.
- Transport addresses are validated with `tor_addr_port_split()`.
- The managed proxy executable path comes from torrc `ClientTransportPlugin`/`ServerTransportPlugin` directives, not from control port input, limiting injection scope.
- Environment variables are constructed from trusted internal state.

### Authentication Enforcement
- `is_valid_initial_command()` properly restricts pre-auth commands to PROTOCOLINFO, AUTHCHALLENGE, AUTHENTICATE, and QUIT.
- `have_sent_protocolinfo` prevents PROTOCOLINFO replay.
- `safecookie_client_hash` prevents AUTHCHALLENGE after cookie auth has started.

### ADD_ONION
- Key material is properly wiped via `CMD_FL_WIPE` flag.
- Port parsing uses `hs_parse_port_config()` which validates inputs.
- MaxStreams is bounded to 0–65535.

---

## Recommendations

1. **Finding 1 (LOADCONF `%include`):** The LOADCONF handler should either:
   - Use `config_get_lines()` (like SETCONF does) instead of `config_get_lines_include()`, disabling `%include` processing for control port-supplied configuration, or
   - Explicitly strip `%include` directives from LOADCONF input before processing.

2. **Finding 2 (ClientName):** Add `goto err;` after the ClientName length check error reply on line 140.

3. **Findings 3–4 (PROTOCOLINFO info leak):** These are by specification design. If the threat model includes untrusted local network access to the control port, consider whether these pre-auth disclosures are acceptable.

4. **Finding 5 (Integer truncation):** Change the cast on line 469 from `(int)data_len` to `(uint32_t)data_len` or use `size_t` for `incoming_cmd_cur_len`.

5. **Findings 6–7 (GETINFO info disclosure):** Consider implementing per-command authorization levels on the control port, allowing controllers to be granted access to specific command subsets.
