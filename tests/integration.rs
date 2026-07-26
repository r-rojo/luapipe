//! There's no existing `taskpipe/policy/policy.lua` to test against yet —
//! `taskpipe` doesn't exist on disk. These fixtures stand in for it: one
//! `on_request`-shaped hook (what taskpipe will eventually call) and one
//! deliberately differently-shaped `on_pressure` hook, to actually exercise
//! the "generalized enough for rampipe's on_pressure/after_swap hooks"
//! claim rather than just assert it.

use luapipe::{Error, PolicyHost};
use serde::{Deserialize, Serialize};
use std::io::Write;
use tempfile::NamedTempFile;

fn script(source: &str) -> NamedTempFile {
    let mut f = NamedTempFile::with_suffix(".lua").expect("create temp script");
    f.write_all(source.as_bytes()).expect("write script");
    f.flush().expect("flush script");
    f
}

#[derive(Serialize)]
struct Task {
    prompt: String,
    est_tokens: u32,
}

#[derive(Deserialize, Debug, PartialEq)]
struct RouteDecision {
    backend: String,
    approved: bool,
}

#[derive(Serialize)]
struct PressureInfo {
    used_bytes: u64,
    limit_bytes: u64,
}

#[derive(Deserialize, Debug, PartialEq)]
struct EvictionDecision {
    evict_model_id: Option<u64>,
    reason: String,
}

#[test]
fn on_request_shaped_hook_round_trips() {
    let f = script(
        r#"
        function on_request(task)
            return {
                backend = task.est_tokens > 1000 and "cloud" or "local",
                approved = true,
            }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let small: RouteDecision = host
        .call(
            "on_request",
            Task { prompt: "hi".into(), est_tokens: 10 },
        )
        .expect("call on_request");
    assert_eq!(small, RouteDecision { backend: "local".into(), approved: true });

    let big: RouteDecision = host
        .call(
            "on_request",
            Task { prompt: "essay".into(), est_tokens: 5000 },
        )
        .expect("call on_request");
    assert_eq!(big, RouteDecision { backend: "cloud".into(), approved: true });
}

/// Proves genericity: a second, differently-shaped hook (different argument
/// fields, different return fields, different name) against the same
/// `PolicyHost`/`call` API — this is the actual test of "rampipe can use
/// this for on_pressure/after_swap hooks later" rather than just a claim.
#[test]
fn differently_shaped_hook_round_trips_through_the_same_generic_call() {
    let f = script(
        r#"
        function on_pressure(info)
            if info.used_bytes > info.limit_bytes then
                return { evict_model_id = 7, reason = "over limit" }
            end
            return { evict_model_id = nil, reason = "within budget" }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let decision: EvictionDecision = host
        .call("on_pressure", PressureInfo { used_bytes: 100, limit_bytes: 50 })
        .expect("call on_pressure");
    assert_eq!(
        decision,
        EvictionDecision { evict_model_id: Some(7), reason: "over limit".into() }
    );

    let decision: EvictionDecision = host
        .call("on_pressure", PressureInfo { used_bytes: 10, limit_bytes: 50 })
        .expect("call on_pressure");
    assert_eq!(
        decision,
        EvictionDecision { evict_model_id: None, reason: "within budget".into() }
    );
}

#[test]
fn missing_hook_is_a_distinct_error() {
    let f = script("function some_other_function() end");
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    assert!(matches!(result, Err(Error::MissingHook(name)) if name == "on_request"));
}

#[test]
fn malformed_return_value_is_a_distinct_error() {
    let f = script(
        r#"
        function on_request(task)
            return "not a table at all"
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    assert!(matches!(result, Err(Error::MalformedReturn { hook, .. }) if hook == "on_request"));
}

#[test]
fn lua_runtime_error_is_a_distinct_error() {
    let f = script(
        r#"
        function on_request(task)
            error("policy script exploded on purpose")
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    assert!(matches!(result, Err(Error::Runtime { hook, .. }) if hook == "on_request"));
}

#[test]
fn syntax_error_fails_to_load() {
    let f = script("function on_request(task this is not valid lua");
    let result = PolicyHost::load(f.path());
    assert!(matches!(result, Err(Error::Load { .. })));
}

#[test]
fn nonexistent_script_path_is_a_distinct_error() {
    let result = PolicyHost::load(std::path::Path::new("/nonexistent/policy.lua"));
    assert!(matches!(result, Err(Error::ReadScript { .. })));
}

#[test]
fn os_execute_is_sandboxed_out() {
    let f = script(
        r#"
        function on_request(task)
            os.execute("echo this should not be callable")
            return { backend = "local", approved = true }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    // os.execute is nil'd out, so calling it as a function is a Lua
    // runtime error ("attempt to call a nil value") - the sandbox working
    // as intended, not a crash and not a silent shell-out.
    assert!(matches!(result, Err(Error::Runtime { hook, .. }) if hook == "on_request"));
}

#[test]
fn require_is_sandboxed_out() {
    let f = script(
        r#"
        function on_request(task)
            local m = require("os")
            return { backend = "local", approved = true }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    assert!(matches!(result, Err(Error::Runtime { hook, .. }) if hook == "on_request"));
}

#[test]
fn io_is_sandboxed_out() {
    let f = script(
        r#"
        function on_request(task)
            local fh = io.open("/tmp/should_not_open.txt", "w")
            return { backend = "local", approved = true }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let result: Result<RouteDecision, Error> = host.call(
        "on_request",
        Task { prompt: "hi".into(), est_tokens: 1 },
    );
    assert!(matches!(result, Err(Error::Runtime { hook, .. }) if hook == "on_request"));
}

#[test]
fn harmless_os_functions_still_work() {
    // Only the dangerous members of `os` are removed - os.time and friends
    // stay available, since a routing/policy script legitimately wanting
    // the current time isn't a risk.
    let f = script(
        r#"
        function on_request(task)
            local t = os.time()
            return { backend = "local", approved = t > 0 }
        end
        "#,
    );
    let host = PolicyHost::load(f.path()).expect("load policy script");

    let decision: RouteDecision = host
        .call("on_request", Task { prompt: "hi".into(), est_tokens: 1 })
        .expect("call on_request");
    assert!(decision.approved);
}
