use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::unistd::{close, dup2, execve, pipe, write};
use secrecy::ExposeSecret;

use crate::audit;
use crate::config::Config;
use crate::error::S2Error;
use crate::provider::cache::ProviderCache;
use crate::provider::ProviderRegistry;
use crate::store::SecretStore;

/// Prepare stdin before exec. No background writer, partial delivery or
/// dependence on the child reading promptly. Fail if this pipe cannot fit it.
fn private_input(value: &[u8]) -> nix::Result<OwnedFd> {
    let (reader, writer) = pipe()?;
    for end in [&reader, &writer] {
        if end.as_raw_fd() <= 2 {
            return Err(nix::errno::Errno::EBADF);
        }
        fcntl(end.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    }
    fcntl(writer.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    if write(&writer, value)? != value.len() {
        return Err(nix::errno::Errno::EIO);
    }
    drop(writer);
    Ok(reader)
}

/// This branch never constructs an environment from the store or resolves
/// providers. Only public caller input is used to construct argv.
pub fn run_stdin(
    config: &Config,
    files: &[PathBuf],
    key: &str,
    cmd: &[String],
) -> Result<(), S2Error> {
    let refused = || S2Error::ExecFailed("stdin delivery refused".into());
    let [file] = files else { return Err(refused()) };
    let program = cmd.first().ok_or_else(refused)?;
    if !Path::new(program).is_absolute() || key.is_empty() {
        return Err(refused());
    }
    let argv = cmd
        .iter()
        .map(|arg| CString::new(arg.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| refused())?;

    let mut store = SecretStore::new(None, None);
    store.load_file(file, config).map_err(|_| refused())?;
    let entries = store.entries(&[key.to_owned()]);
    let [(_, entry)] = entries.as_slice() else {
        return Err(refused());
    };
    let value = entry.value.expose_secret();
    if !(1..=4096).contains(&value.len()) || crate::provider::parse_uri(value).is_some() {
        return Err(refused());
    }

    audit::log_access(config, "exec-stdin", "one local key requested");
    let reader = private_input(value.as_bytes()).map_err(|_| refused())?;
    drop(store);
    // dup2 installs the sole inheritable read end at fd 0. Both original
    // descriptors are gone before the target starts. Preserve the PID.
    dup2(reader.as_raw_fd(), 0).map_err(|_| refused())?;
    drop(reader);
    let envp: [CString; 0] = [];
    let _ = execve(&argv[0], &argv, &envp);
    // execve returns only on failure. Do not retry or invoke a shell.
    let _ = close(0);
    Err(refused())
}

/// Load secrets and exec the given command, replacing the current process.
#[allow(clippy::too_many_arguments)]
pub fn run(
    config: &Config,
    registry: ProviderRegistry,
    cache: ProviderCache,
    files: Vec<PathBuf>,
    keys: Vec<String>,
    profile: Option<String>,
    clean_env: bool,
    dry_run: bool,
    cmd: Vec<String>,
) -> Result<(), S2Error> {
    let files = config.resolve_files(&files, &profile)?;
    let keys = config.resolve_keys(&keys, &profile);

    let mut store = SecretStore::new(Some(registry), Some(cache));
    store.load_files(&files, config)?;

    let env_map = store.to_env_map(&keys);

    if dry_run {
        let mut key_names: Vec<&str> = env_map.keys().map(|s| s.as_str()).collect();
        key_names.sort_unstable();

        audit::log_access(
            config,
            "exec-dry-run",
            &format!("cmd={} keys=[{}]", cmd[0], key_names.join(",")),
        );

        println!("DRY RUN — no command executed");
        println!();
        println!("Files:");
        for f in &files {
            println!("  {}", f.display());
        }
        println!();
        println!("Keys ({}):", key_names.len());
        for k in &key_names {
            println!("  {}", k);
        }
        println!();
        println!(
            "Environment: {}",
            if clean_env {
                "clean (keeps PATH HOME TERM USER SHELL LANG)"
            } else {
                "inherited from parent shell"
            }
        );
        println!("Command: {}", cmd.join(" "));

        store.flush_cache()?;
        return Ok(());
    }

    // Audit log
    let key_names: Vec<&str> = env_map.keys().map(|s| s.as_str()).collect();
    audit::log_access(
        config,
        "exec",
        &format!("cmd={} keys=[{}]", cmd[0], key_names.join(",")),
    );

    // Flush provider cache before execve (destructors won't run after process replacement)
    store.flush_cache()?;

    // Build environment
    let mut env_vars: Vec<(String, String)> = if clean_env {
        let keep = ["PATH", "HOME", "TERM", "USER", "SHELL", "LANG"];
        keep.iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
            .collect()
    } else {
        std::env::vars().collect()
    };

    // Overlay secrets
    for (k, v) in &env_map {
        env_vars.retain(|(ek, _)| ek != k);
        env_vars.push((k.clone(), v.clone()));
    }

    // Resolve program path via PATH lookup
    let program = resolve_program(&cmd[0], &env_vars)?;

    let c_program = CString::new(program.to_string_lossy().as_ref())
        .map_err(|e| S2Error::ExecFailed(format!("invalid command: {}", e)))?;

    let c_args: Vec<CString> = cmd
        .iter()
        .map(|a| CString::new(a.as_str()).unwrap())
        .collect();

    let c_env: Vec<CString> = env_vars
        .iter()
        .map(|(k, v)| CString::new(format!("{}={}", k, v)).unwrap())
        .collect();

    // execve replaces the current process — this does not return on success
    match nix::unistd::execve(&c_program, &c_args, &c_env) {
        Ok(never) => match never {},
        Err(e) => Err(S2Error::ExecFailed(format!("exec failed: {}", e))),
    }
}

/// Resolve a program name to an absolute path by searching PATH.
fn resolve_program(name: &str, env_vars: &[(String, String)]) -> Result<PathBuf, S2Error> {
    // If it contains a slash, use as-is
    if name.contains('/') {
        return Ok(PathBuf::from(name));
    }

    // Search PATH
    let path_var = env_vars
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .unwrap_or("/usr/bin:/bin");

    for dir in path_var.split(':') {
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(S2Error::ExecFailed(format!("command not found: {}", name)))
}
