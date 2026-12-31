mod audit;
mod cli;
mod commands;
mod config;
mod crypto;
mod error;
mod keychain;
mod mask;
mod parser;
mod permissions;
mod provider;
mod store;

use clap::{CommandFactory, Parser};

use cli::{Cli, Command};
use config::Config;
use provider::cache::ProviderCache;
use provider::ProviderRegistry;

fn init_providers(config: &Config, profile: &Option<String>) -> (ProviderRegistry, ProviderCache) {
    let registry = match ProviderRegistry::from_config(config.effective_providers(profile)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("s2: provider init error: {}", e);
            std::process::exit(1);
        }
    };

    let cache = match ProviderCache::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("s2: warning: could not load provider cache: {}", e);
            ProviderCache::default()
        }
    };

    (registry, cache)
}

fn main() {
    if let Err(e) = run(Cli::parse().command) {
        eprintln!("s2: {}", e);
        std::process::exit(1);
    }
}

fn run(command: Command) -> Result<(), error::S2Error> {
    if let Command::Scan {
        list_rules: true,
        json: true,
        ref view,
        ..
    } = command
    {
        return commands::scan::list_rules_json(view);
    }

    if matches!(&command, Command::Health { view, .. } if *view != Default::default()) {
        let unavailable = || error::S2Error::Config("cannot report health".into());
        let config = Config::load().map_err(|_| unavailable())?;
        // Only file selection is still setup. A failed stdout write is an I/O error.
        return dispatch(command, config).map_err(|err| match err {
            error::S2Error::NoFiles | error::S2Error::ProfileNotFound(_) => unavailable(),
            other => other,
        });
    }

    if matches!(command, Command::Scan { summary: true, .. }) {
        let unavailable = || error::S2Error::Config("cannot summarize scan".into());
        let config = commands::scan::load_scan_config().ok_or_else(unavailable)?;
        // Redact setup details, but preserve output errors such as a closed pipe.
        return dispatch(command, config).map_err(|err| match err {
            error::S2Error::Config(_) => unavailable(),
            other => other,
        });
    }

    let config = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("s2: config error: {}", e);
            std::process::exit(1);
        }
    };

    dispatch(command, config)
}

fn dispatch(command: Command, config: Config) -> Result<(), error::S2Error> {
    match command {
        Command::Exec {
            files,
            keys,
            profile,
            clean_env,
            stdin_key,
            dry_run,
            cmd,
        } => {
            if let Some(key) = stdin_key {
                commands::exec::run_stdin(&config, &files, &key, &cmd)
            } else {
                let (registry, cache) = init_providers(&config, &profile);
                commands::exec::run(
                    &config, registry, cache, files, keys, profile, clean_env, dry_run, cmd,
                )
            }
        }

        Command::List { files, profile } => {
            let (registry, cache) = init_providers(&config, &profile);
            commands::list::run(&config, registry, cache, files, profile)
        }

        Command::Check {
            keys,
            files,
            profile,
        } => {
            let (registry, cache) = init_providers(&config, &profile);
            commands::check::run(&config, registry, cache, keys, files, profile)
        }

        Command::Init { path, no_encrypt } => commands::init::run(&config, path, no_encrypt),

        Command::Set { key, file } => commands::set::run(&config, key, file),

        Command::Migrate { source, file, ssm } => {
            commands::migrate::run(&config, source, file, ssm)
        }

        Command::Unset { key, file } => commands::unset::run(&config, key, file),

        Command::Encrypt { path } => commands::encrypt::run(&config, path),

        Command::Decrypt { path } => commands::decrypt::run(&config, path),

        Command::Edit { path } => commands::edit::run(&config, path),

        Command::Health {
            files,
            profile,
            json,
            require_encrypted,
            view,
        } => commands::health::run(&config, files, profile, json, require_encrypted, view),

        Command::Redact { files, profile } => {
            let (registry, cache) = init_providers(&config, &profile);
            commands::redact::run(&config, registry, cache, files, profile)
        }

        Command::Scan {
            paths,
            staged,
            no_ignore,
            json,
            summary,
            entropy,
            learn,
            allow,
            allow_with_context,
            allowlist,
            list_rules,
            view: _,
        } => commands::scan::run(
            &config,
            paths,
            staged,
            no_ignore,
            json,
            summary,
            entropy,
            learn,
            allow,
            allow_with_context,
            allowlist,
            list_rules,
        ),

        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "s2", &mut std::io::stdout());
            Ok(())
        }

        Command::Hook { format } => commands::hook::run(&config, &format),
    }
}
