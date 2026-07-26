# luapipe

A minimal, sandboxed Lua 5.4 policy host, via [`mlua`](https://docs.rs/mlua).

Trunk crate, sibling to [`halfpipe`](../halfpipe)/[`logpipe`](../logpipe) —
deliberately generic. `PolicyHost` loads a script once and exposes a
*generic* hook-call API, not one hardcoded to a single hook shape:

```rust
let host = PolicyHost::load(Path::new("policy.lua"))?;
let decision: RouteDecision = host.call("on_request", task)?;
```

`T: Serialize` and `R: DeserializeOwned` — any hook name, any
argument/return shape. Built this way specifically so more than one
consumer can use it: an orchestrator's `on_request`, or a memory-residency
scheduler's `on_pressure`/`after_swap`, each with its own argument/return
types, against the same primitive.

## Status

Built ahead of `taskpipe` (a not-yet-scaffolded orchestrator project) —
there's no existing `taskpipe/policy/policy.lua` to test against yet, so
`tests/integration.rs` uses its own fixtures instead: one `on_request`
hook and one deliberately differently-shaped `on_pressure` hook, both
round-tripping through the same generic `call`. 11 tests, all passing.

## Sandbox

Built at construction time, not pruned after the fact — `Lua::new_with`
only loads `table`/`string`/`math`/`utf8`/`os`, explicitly leaving out:

- **`io`** — the whole library, never loaded.
- **`require`**/`package.*` — never loaded (`StdLib::PACKAGE` excluded).
- **`os.execute`** — the specific thing asked to be excluded — plus
  `os.exit`/`os.remove`/`os.rename`/`os.tmpname`, same risk class
  (process control / filesystem mutation), not explicitly requested but
  clearly in scope for "sandbox the Lua state." The rest of `os`
  (`os.time`, `os.date`, `os.clock`, ...) stays available — a
  routing/policy script legitimately wanting the current time isn't a
  risk.

Standard Lua 5.4 (the `lua54` feature) has no `Lua::sandbox()` method —
that's a Luau (Roblox's fork)-only API — so this is the only sandboxing
lever available, and it's applied at load time rather than by loading
everything and deleting parts afterward: a library never loaded can't be
reached through some other path the way a merely-deleted-from-globals one
theoretically could.

Tested directly, not just asserted: `os_execute_is_sandboxed_out`,
`require_is_sandboxed_out`, and `io_is_sandboxed_out` each try the
forbidden thing from inside a hook and assert it fails as a Lua runtime
error (calling something that doesn't exist), not a crash and not a
silent success. `harmless_os_functions_still_work` checks the opposite —
`os.time()` still works.

## Errors

`mlua::Error` doesn't leak out of the public API — every `PolicyHost`
method returns `luapipe::Result<T>` (`= Result<T, luapipe::Error>`).
Distinct variants for a missing hook, a malformed return value, and a Lua
runtime error, per the design brief, plus a few natural adjacent cases
(script read failure, sandboxed-Lua-state construction failure, script
load/syntax failure, argument conversion failure). Underlying `mlua::
Error`s are kept as `#[source]` for diagnostic chaining, not thrown away.

## Explicitly not implemented (out of scope for this pass)

- Event history / `logpipe` read access from inside a policy script
- Script hot-reload — `PolicyHost::load` is a one-shot constructor
- Concurrent Lua states — one `Lua` per `PolicyHost`, no pooling

## Not done here

`taskpipe/src/policy.rs` still needs to be pointed at this crate instead
of using `mlua` directly — out of scope until `taskpipe` itself exists.
