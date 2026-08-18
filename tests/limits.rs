//! The bounds a consumer needs before it will run a script on a thread it
//! cannot afford to lose.
//!
//! The motivating consumer is `sensepipe`, whose Lua hooks run on the same
//! worker thread that is draining a kernel capture ring: a script author's
//! accidental infinite loop there is not a slow script, it is a sensor that
//! stops seeing traffic and never says so.

use luapipe::{Error, Limits, PolicyHost};
use std::path::Path;

fn host(source: &str, limits: Limits) -> PolicyHost {
    PolicyHost::load_source_with_limits(source, Path::new("<test>"), limits)
        .expect("script should load")
}

#[test]
fn an_infinite_loop_in_a_hook_is_aborted_rather_than_hanging() {
    let host = host(
        "function spin() while true do end end",
        Limits::instructions(100_000),
    );

    let result: Result<(), _> = host.call("spin", ());
    match result {
        Err(Error::InstructionLimit { hook, budget }) => {
            assert_eq!(hook, "spin");
            assert_eq!(budget, 100_000);
        }
        other => panic!("expected an instruction limit, got {other:?}"),
    }
}

#[test]
fn a_script_within_budget_is_untouched() {
    let host = host(
        "function count(n) local t = 0 for i = 1, n do t = t + i end return t end",
        Limits::instructions(1_000_000),
    );

    let total: i64 = host.call("count", 1000).expect("a small loop is not a runaway one");
    assert_eq!(total, 500_500);
}

#[test]
fn the_budget_is_per_call_and_not_cumulative() {
    // Each call costs well under the budget, but ten of them together cost
    // more than it. Cumulative accounting would abort a script that never
    // did anything wrong, which is the bug this test exists to prevent.
    let host = host(
        "function work() local t = 0 for i = 1, 2000 do t = t + i end return t end",
        Limits::instructions(50_000),
    );

    for attempt in 0..10 {
        let total: i64 = host
            .call("work", ())
            .unwrap_or_else(|e| panic!("call {attempt} should stay in budget: {e}"));
        assert_eq!(total, 2_001_000);
    }
}

#[test]
fn a_runaway_at_script_top_level_is_aborted_at_load() {
    let result = PolicyHost::load_source_with_limits(
        "while true do end",
        Path::new("<test>"),
        Limits::instructions(50_000),
    );

    assert!(
        matches!(result, Err(Error::InstructionLimit { .. })),
        "a hang at file scope stalls the loading thread just as thoroughly as one in a hook"
    );
}

#[test]
fn an_unbounded_table_hits_the_memory_cap() {
    let host = host(
        "function grow() local t = {} local i = 1 while true do t[i] = string.rep('x', 1024) i = i + 1 end end",
        Limits { instruction_budget: None, memory_bytes: Some(2 * 1024 * 1024) },
    );

    let result: Result<(), _> = host.call("grow", ());
    match result {
        Err(Error::MemoryLimit { hook, limit }) => {
            assert_eq!(hook, "grow");
            assert_eq!(limit, 2 * 1024 * 1024);
        }
        other => panic!("expected a memory limit, got {other:?}"),
    }
}

#[test]
fn a_scripts_own_error_is_still_reported_as_a_runtime_error() {
    // Both an abort and an `error()` arrive as an mlua runtime error, and
    // reporting the second as "exceeded its instruction budget" would send
    // an operator hunting a performance problem that does not exist.
    let host = host(
        "function boom() error('deliberate') end",
        Limits::instructions(1_000_000),
    );

    let result: Result<(), _> = host.call("boom", ());
    assert!(
        matches!(result, Err(Error::Runtime { .. })),
        "a script that raises is not a script that overran"
    );
}

#[test]
fn limits_are_off_by_default() {
    // The existing consumers pass no limits and must keep working; a
    // default that quietly capped them would break them at some traffic
    // volume rather than at compile time.
    let limits = PolicyHost::load_source("function f() return 1 end", Path::new("<test>"))
        .expect("load")
        .limits();
    assert!(limits.instruction_budget.is_none());
    assert!(limits.memory_bytes.is_none());
}

#[test]
fn has_hook_reports_what_the_script_defined() {
    let host = host("function present() end", Limits::default());
    assert!(host.has_hook("present"));
    assert!(!host.has_hook("absent"));
}
