//! A minimal, sandboxed Lua 5.4 policy host, via `mlua`.
//!
//! Trunk crate, sibling to `halfpipe`/`logpipe` — deliberately generic. A
//! `PolicyHost` loads a script once and then exposes a *generic* hook-call
//! API (`call::<T, R>(name, arg)`), not one hardcoded to a single hook
//! shape, so different consumers can define their own hook names and
//! argument/return types against the same primitive (e.g. an orchestrator's
//! `on_request`, or a memory-residency scheduler's `on_pressure`/
//! `after_swap`, each with its own argument/return shape).

use mlua::{Lua, LuaOptions, LuaSerdeExt, StdLib};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};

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

/// A loaded, sandboxed Lua policy script. Construct once via [`PolicyHost::
/// load`], then call into it repeatedly via [`PolicyHost::call`].
pub struct PolicyHost {
    lua: Lua,
}

impl PolicyHost {
    /// Reads `script_path`, builds a sandboxed Lua state, and executes the
    /// script's top-level code once (so any hook functions it defines —
    /// e.g. `function on_request(task) ... end` — become callable
    /// afterward via [`PolicyHost::call`]).
    pub fn load(script_path: &Path) -> Result<Self> {
        let source = std::fs::read_to_string(script_path).map_err(|source| Error::ReadScript {
            path: script_path.to_path_buf(),
            source,
        })?;
        Self::load_source(&source, script_path)
    }

    /// Like [`PolicyHost::load`], but takes the script's source text
    /// directly instead of reading it from disk — for a policy compiled
    /// into the consuming binary via `include_str!`, which has no real
    /// path to read from. `display_path` is only used for Lua's own error
    /// messages (`set_name`) and this call's own `Error::Load` variant, so
    /// it doesn't need to point at a file that actually exists.
    pub fn load_source(source: &str, display_path: &Path) -> Result<Self> {
        let lua = Self::sandboxed_lua()?;

        lua.load(source)
            .set_name(display_path.to_string_lossy())
            .exec()
            .map_err(|source| Error::Load {
                path: display_path.to_path_buf(),
                source,
            })?;

        Ok(PolicyHost { lua })
    }

    fn sandboxed_lua() -> Result<Lua> {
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

        let lua_result: mlua::Value = func.call(lua_arg).map_err(|source| Error::Runtime {
            hook: hook_name.to_string(),
            source,
        })?;

        self.lua.from_value(lua_result).map_err(|source| Error::MalformedReturn {
            hook: hook_name.to_string(),
            source,
        })
    }
}
