//! A minimal, sandboxed Lua 5.4 policy host, via `mlua`.
//!
//! Trunk crate, sibling to `halfpipe`/`logpipe` — deliberately generic. A
//! `PolicyHost` loads a script once and then exposes a *generic* hook-call
//! API (`call::<T, R>(name, arg)`), not one hardcoded to a single hook
//! shape, so different consumers can define their own hook names and
//! argument/return types against the same primitive (e.g. an orchestrator's
//! `on_request`, or a memory-residency scheduler's `on_pressure`/
//! `after_swap`, each with its own argument/return shape).

/// Re-exported so a consumer registering globals through
/// [`PolicyHost::lua`] links the same mlua this host was built with.
pub use mlua;

use mlua::{HookTriggers, Lua, LuaOptions, LuaSerdeExt, StdLib, VmState};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

/// Lua stdlib members that are never available to a policy script, even
/// though their parent library is otherwise loaded: `os.execute` runs
/// arbitrary shell commands (the specific thing the task asked to
/// exclude); `os.exit`/`os.remove`/`os.rename`/`os.tmpname` are the same
/// risk class (process control / filesystem mutation) and excluded for the
/// same reason, not explicitly requested but clearly in scope for "sandbox
/// the Lua state". `os.time`/`os.date`/`os.clock` and the rest of `os`
/// stay available — a routing/policy script legitimately wanting the
/// current time isn't a risk.
const DANGEROUS_OS_FUNCTIONS: &[&str] = &["execute", "exit", "remove", "rename", "tmpname"];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read policy script {path}: {source}")]
    ReadScript {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to construct the sandboxed Lua state: {0}")]
    Sandbox(#[source] mlua::Error),

    #[error("failed to load/execute policy script {path}: {source}")]
    Load {
        path: PathBuf,
        #[source]
        source: mlua::Error,
    },

    #[error("hook '{0}' is not defined in the policy script")]
    MissingHook(String),

    #[error("failed to convert the argument for hook '{hook}': {source}")]
    ArgConversion {
        hook: String,
        #[source]
        source: mlua::Error,
    },

    #[error(
        "hook '{hook}' exceeded its instruction budget of {budget} and was aborted"
    )]
    InstructionLimit { hook: String, budget: u32 },

    #[error("hook '{hook}' exceeded its memory limit of {limit} bytes")]
    MemoryLimit { hook: String, limit: usize },

    #[error("lua runtime error in hook '{hook}': {source}")]
    Runtime {
        hook: String,
        #[source]
        source: mlua::Error,
    },

    #[error("hook '{hook}' returned a value that doesn't match the expected shape: {source}")]
    MalformedReturn {
        hook: String,
        #[source]
        source: mlua::Error,
    },
}

pub type Result<T> = std::result::Result<T, Error>;

/// How often the instruction hook runs, in VM instructions.
///
/// The budget is only ever checked at this granularity, so a script can
/// overrun by up to this much before it is stopped. 1000 is small enough
/// that the overrun is irrelevant next to any real budget and large enough
/// that the hook itself is not the cost -- a hook firing every instruction
/// roughly halves throughput, which would make the limit more expensive
/// than the thing it protects against.
const INSTRUCTION_GRANULARITY: u32 = 1_000;

/// Bounds on what one script may consume, applied to the whole state.
///
/// Both default to `None`, which is unlimited and the historical behaviour.
/// A consumer running untrusted-ish scripts on a thread it cannot afford to
/// lose -- a sensor worker, say, where a script author's accidental
/// `while true do end` would otherwise stall packet processing on that core
/// forever -- should set both.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    /// VM instructions one [`PolicyHost::call`] may execute before it is
    /// aborted. Per call, not per host: the budget is reset on entry, so a
    /// script that stays under it is never penalised for having been called
    /// before.
    pub instruction_budget: Option<u32>,
    /// Bytes the Lua state may have allocated at once. Unlike the
    /// instruction budget this is a property of the state rather than of a
    /// call, because a script that retains a growing table between calls is
    /// exactly the leak worth catching.
    pub memory_bytes: Option<usize>,
}

impl Limits {
    pub const fn instructions(budget: u32) -> Self {
        Self { instruction_budget: Some(budget), memory_bytes: None }
    }

    pub const fn with_memory(mut self, bytes: usize) -> Self {
        self.memory_bytes = Some(bytes);
        self
    }
}

/// Shared with the instruction hook, which cannot borrow the host.
#[derive(Debug)]
struct Budget {
    remaining: AtomicI64,
    /// Set by the hook when it aborts, so [`PolicyHost::call`] can tell its
    /// own abort apart from a script that raised an error by itself. Both
    /// arrive as the same `mlua::Error::RuntimeError`, and reporting a
    /// runaway loop as "the script errored" would send an operator looking
    /// in the wrong place.
    exhausted: AtomicBool,
}

/// True if a memory limit rejection is anywhere in the error chain. mlua
/// wraps the original in `CallbackError`/`WithContext` as it unwinds, so
/// matching only the outermost variant misses it.
fn hit_memory_limit(error: &mlua::Error) -> bool {
    match error {
        mlua::Error::MemoryError(_) => true,
        mlua::Error::CallbackError { cause, .. } => hit_memory_limit(cause),
        mlua::Error::WithContext { cause, .. } => hit_memory_limit(cause),
        _ => false,
    }
}

/// A loaded, sandboxed Lua policy script. Construct once via [`PolicyHost::
/// load`], then call into it repeatedly via [`PolicyHost::call`].
pub struct PolicyHost {
    lua: Lua,
    limits: Limits,
    budget: Arc<Budget>,
}

impl PolicyHost {
    /// Reads `script_path`, builds a sandboxed Lua state, and executes the
    /// script's top-level code once (so any hook functions it defines —
    /// e.g. `function on_request(task) ... end` — become callable
    /// afterward via [`PolicyHost::call`]).
    pub fn load(script_path: &Path) -> Result<Self> {
        Self::load_with_limits(script_path, Limits::default())
    }

    /// [`PolicyHost::load`] with bounds on what the script may consume. See
    /// [`Limits`].
    pub fn load_with_limits(script_path: &Path, limits: Limits) -> Result<Self> {
        let source = std::fs::read_to_string(script_path).map_err(|source| Error::ReadScript {
            path: script_path.to_path_buf(),
            source,
        })?;
        Self::load_source_with_limits(&source, script_path, limits)
    }

    /// Like [`PolicyHost::load`], but takes the script's source text
    /// directly instead of reading it from disk — for a policy compiled
    /// into the consuming binary via `include_str!`, which has no real
    /// path to read from. `display_path` is only used for Lua's own error
    /// messages (`set_name`) and this call's own `Error::Load` variant, so
    /// it doesn't need to point at a file that actually exists.
    pub fn load_source(source: &str, display_path: &Path) -> Result<Self> {
        Self::load_source_with_limits(source, display_path, Limits::default())
    }

    /// [`PolicyHost::load_source`] with bounds on what the script may
    /// consume. See [`Limits`].
    ///
    /// The limits are in force for the script's own top-level code as well
    /// as for later [`PolicyHost::call`]s, because `while true do end` at
    /// file scope hangs the loading thread just as thoroughly as one inside
    /// a hook.
    pub fn load_source_with_limits(
        source: &str,
        display_path: &Path,
        limits: Limits,
    ) -> Result<Self> {
        let budget = Arc::new(Budget {
            remaining: AtomicI64::new(limits.instruction_budget.unwrap_or(0) as i64),
            exhausted: AtomicBool::new(false),
        });
        let lua = Self::sandboxed_lua(limits, &budget)?;

        let load_result = lua
            .load(source)
            .set_name(display_path.to_string_lossy())
            .exec();

        if let Err(source) = load_result {
            // The same three-way classification `call` does, for the same
            // reason: an operator needs to know whether the script is
            // broken or merely too expensive.
            if budget.exhausted.load(Ordering::Relaxed) {
                return Err(Error::InstructionLimit {
                    hook: format!("<top level of {}>", display_path.display()),
                    budget: limits.instruction_budget.unwrap_or(0),
                });
            }
            if hit_memory_limit(&source) {
                return Err(Error::MemoryLimit {
                    hook: format!("<top level of {}>", display_path.display()),
                    limit: limits.memory_bytes.unwrap_or(0),
                });
            }
            return Err(Error::Load { path: display_path.to_path_buf(), source });
        }

        Ok(PolicyHost { lua, limits, budget })
    }

    fn sandboxed_lua(limits: Limits, budget: &Arc<Budget>) -> Result<Lua> {
        // Deliberately excludes StdLib::IO (whole `io` library) and
        // StdLib::PACKAGE (which provides `require`/`package.*`) at
        // construction, rather than loading everything and trying to prune
        // it after the fact — a library never loaded can't be reached
        // through some other path (e.g. debug.getregistry tricks) the way
        // a merely-deleted-from-globals one theoretically could.
        let libs = StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8 | StdLib::OS;
        let lua = Lua::new_with(libs, LuaOptions::new()).map_err(Error::Sandbox)?;

        // `os` itself is useful (os.time/os.date/os.clock) so it's loaded
        // above; its dangerous members are removed individually here.
        if let Ok(os) = lua.globals().get::<mlua::Table>("os") {
            for name in DANGEROUS_OS_FUNCTIONS {
                os.set(*name, mlua::Value::Nil).map_err(Error::Sandbox)?;
            }
        }

        // Set before anything runs, so the limit also covers the script's
        // top-level allocations. Requires mlua's own allocator, which the
        // `vendored` feature this crate builds with provides.
        if let Some(bytes) = limits.memory_bytes {
            lua.set_memory_limit(bytes).map_err(Error::Sandbox)?;
        }

        // Installed only when there is a budget: an instruction hook is not
        // free, and a consumer that hasn't asked for one shouldn't pay for
        // it.
        if limits.instruction_budget.is_some() {
            let budget = Arc::clone(budget);
            lua.set_hook(
                HookTriggers::new().every_nth_instruction(INSTRUCTION_GRANULARITY),
                move |_lua, _debug| {
                    let step = i64::from(INSTRUCTION_GRANULARITY);
                    // `fetch_sub` returns the value before the subtraction,
                    // so `<= step` is the test for "this decrement takes us
                    // to zero or past it".
                    if budget.remaining.fetch_sub(step, Ordering::Relaxed) <= step {
                        budget.exhausted.store(true, Ordering::Relaxed);
                        return Err(mlua::Error::runtime("instruction budget exhausted"));
                    }
                    Ok(VmState::Continue)
                },
            )
            .map_err(Error::Sandbox)?;
        }

        Ok(lua)
    }

    /// Calls the global function named `hook_name`, converting `arg` to a
    /// Lua value and the result back to `R` via serde. Not hardcoded to
    /// any one hook shape — different callers define their own hook names
    /// and argument/return types.
    pub fn call<T, R>(&self, hook_name: &str, arg: T) -> Result<R>
    where
        T: Serialize,
        R: DeserializeOwned,
    {
        let func: Option<mlua::Function> = self.lua.globals().get(hook_name).ok();
        let func = func.ok_or_else(|| Error::MissingHook(hook_name.to_string()))?;

        let lua_arg = self.lua.to_value(&arg).map_err(|source| Error::ArgConversion {
            hook: hook_name.to_string(),
            source,
        })?;

        // Reset per call, not per host: a script that stays under budget
        // should never be aborted because of what an earlier call spent.
        if let Some(budget) = self.limits.instruction_budget {
            self.budget.remaining.store(i64::from(budget), Ordering::Relaxed);
            self.budget.exhausted.store(false, Ordering::Relaxed);
        }

        let lua_result: mlua::Value = func.call(lua_arg).map_err(|source| {
            // A hook abort and a script's own `error()` both surface as a
            // runtime error, so the flag is what tells them apart.
            if self.budget.exhausted.load(Ordering::Relaxed) {
                return Error::InstructionLimit {
                    hook: hook_name.to_string(),
                    budget: self.limits.instruction_budget.unwrap_or(0),
                };
            }
            if hit_memory_limit(&source) {
                return Error::MemoryLimit {
                    hook: hook_name.to_string(),
                    limit: self.limits.memory_bytes.unwrap_or(0),
                };
            }
            Error::Runtime { hook: hook_name.to_string(), source }
        })?;

        self.lua.from_value(lua_result).map_err(|source| Error::MalformedReturn {
            hook: hook_name.to_string(),
            source,
        })
    }

    /// True if the script defines `hook_name`.
    ///
    /// A consumer that fires hooks on a hot path wants to know once, at
    /// load, which hooks exist -- calling a missing hook per event and
    /// discarding [`Error::MissingHook`] pays a global lookup and an error
    /// construction for every event a script never asked to see.
    /// The sandboxed state, so a consumer can install its own globals.
    ///
    /// This host is deliberately generic -- it knows about hooks and
    /// budgets and nothing about what a script is for -- so anything
    /// domain-specific a script needs to *call* is registered by the
    /// consumer through here rather than being added to this crate.
    ///
    /// Register before the first [`PolicyHost::call`]. The script's own
    /// top level has already run by the time this is reachable, so a
    /// global installed here is visible inside hooks and not above them.
    pub fn lua(&self) -> &Lua {
        &self.lua
    }

    pub fn has_hook(&self, hook_name: &str) -> bool {
        self.lua
            .globals()
            .get::<Option<mlua::Function>>(hook_name)
            .ok()
            .flatten()
            .is_some()
    }

    pub const fn limits(&self) -> Limits {
        self.limits
    }
}
