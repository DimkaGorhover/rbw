use std::io::Write as _;

use anyhow::Context as _;
use clap::{CommandFactory as _, Parser as _};

mod actions;
mod commands;
mod draft;
mod sock;
mod tui;

#[derive(Debug, clap::Args)]
struct FindArgs {
    #[arg(help = "Name, URI or UUID of the entry (rm and edit: name or UUID only)", value_parser = commands::parse_needle)]
    needle: commands::Needle,
    #[arg(help = "Username of the entry to display")]
    user: Option<String>,
    #[arg(long, help = "Folder name to search in")]
    folder: Option<String>,
    #[arg(short, long, help = "Ignore case")]
    ignorecase: bool,
}

// names only: no emails in every terminal. Add an upstream's author to
// "Backports from" when its first row is taken or ported (docs/backports.md).
const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\n🔗 ",
    env!("CARGO_PKG_REPOSITORY"),
    "\n👥 Authors: Jesse Luehrs, Dmytro Horkhover",
    "\n🍒 Backports from: Thomas Neumann, Philipp Schmitt, Frederik Schwan",
);

#[derive(Debug, clap::Parser)]
#[command(
    version,
    long_version = LONG_VERSION,
    about = "Unofficial Bitwarden CLI"
)]
enum Opt {
    #[command(about = "Get or set configuration options")]
    Config {
        #[command(subcommand)]
        config: Config,
    },

    #[command(
        about = "Register this device with the Bitwarden server",
        long_about = "Register this device with the Bitwarden server\n\n\
            The official Bitwarden server includes bot detection to prevent \
            brute force attacks. In order to avoid being detected as bot \
            traffic, you will need to use this command to log in with your \
            personal API key (instead of your password) first before regular \
            logins will work."
    )]
    Register,

    #[command(about = "Log in to the Bitwarden server")]
    Login,

    #[command(about = "Unlock the local Bitwarden database")]
    Unlock,

    #[command(about = "Check if the local Bitwarden database is unlocked")]
    Unlocked,

    #[command(about = "Update the local copy of the Bitwarden database")]
    Sync,

    #[command(
        about = "List all entries in the local Bitwarden database",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, folder, type. \
                Multiple fields will be separated by tabs.",
            default_value = "name",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
        #[arg(long, help = "Show only archived entries")]
        archived: bool,
    },

    #[command(about = "Display the password for a given entry")]
    Get {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(short, long, help = "Field to get")]
        field: Option<String>,
        #[arg(long, help = "Display the notes in addition to the password")]
        full: bool,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
        #[cfg(feature = "clipboard")]
        #[structopt(short, long, help = "Copy result to clipboard")]
        clipboard: bool,
        #[structopt(short, long, help = "List fields in this entry")]
        list_fields: bool,
        #[arg(long, help = "Show only archived entries")]
        archived: bool,
    },

    #[command(about = "Search for entries")]
    Search {
        #[arg(help = "Search term to locate entries")]
        term: String,
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, folder, type. \
                Multiple fields will be separated by tabs.",
            default_value = "name",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
        #[arg(long, help = "Show only archived entries")]
        archived: bool,
    },

    #[command(
        about = "Display the authenticator code for a given entry",
        visible_alias = "totp"
    )]
    Code {
        #[command(flatten)]
        find_args: FindArgs,
        #[cfg(feature = "clipboard")]
        #[structopt(long, help = "Copy result to clipboard")]
        clipboard: bool,
    },

    #[command(
        about = "Add a new password to the database",
        long_about = "Add a new password to the database\n\n\
            This command will open a text editor to enter \
            the password and notes. The editor to use is determined \
            by the value of the $VISUAL or $EDITOR environment variables. \
            The first line will be saved as the password and the \
            remainder will be saved as a note. If both are empty, \
            nothing is added."
    )]
    Add {
        #[arg(help = "Name of the password entry")]
        name: String,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
    },

    #[command(
        about = "Generate a new password",
        long_about = "Generate a new password\n\n\
            If given a password entry name, also save the generated \
            password to the database.",
        visible_alias = "gen",
        group = clap::ArgGroup::new("password-type").args(&[
            "no_symbols",
            "only_numbers",
            "nonconfusables",
            "diceware",
        ])
    )]
    Generate {
        #[arg(help = "Length of the password to generate")]
        len: usize,
        #[arg(help = "Name of the password entry")]
        name: Option<String>,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
        #[arg(
            long = "no-symbols",
            help = "Generate a password with no special characters"
        )]
        no_symbols: bool,
        #[arg(
            long = "only-numbers",
            help = "Generate a password consisting of only numbers"
        )]
        only_numbers: bool,
        #[arg(
            long,
            help = "Generate a password without visually similar \
                characters (useful for passwords intended to be \
                written down)"
        )]
        nonconfusables: bool,
        #[arg(
            long,
            help = "Generate a password of multiple dictionary \
                words chosen from the EFF word list. The len \
                parameter for this option will set the number \
                of words to generate, rather than characters."
        )]
        diceware: bool,
    },

    #[command(
        about = "Modify an existing password",
        long_about = "Modify an existing password\n\n\
            This command will open a text editor with the existing \
            password and notes of the given entry for editing. \
            The editor to use is determined  by the value of the \
            $VISUAL or $EDITOR environment variables. The first line \
            will be saved as the password and the remainder will be saved \
            as a note. If stdin is not a terminal, the new contents are \
            read from stdin instead, and empty input is refused. \
            Piped input with only a password keeps the existing notes. \
            The name must match an entry exactly, and an unchanged \
            editor sends nothing."
    )]
    Edit {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "Remove a given entry", visible_alias = "rm")]
    Remove {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "View the password history for a given entry")]
    History {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "Browse the vault in a terminal UI")]
    Tui,

    #[command(about = "Lock the password database")]
    Lock,

    #[command(about = "Remove the local copy of the password database")]
    Purge,

    #[command(name = "stop-agent", about = "Terminate the background agent")]
    StopAgent,

    #[command(
        name = "gen-completions",
        about = "Generate completion script for the given shell"
    )]
    GenCompletions { shell: CompletionShell },

    // e2e only: absent from release builds, so the CLI is unchanged
    #[cfg(debug_assertions)]
    #[command(name = "debug-create", hide = true)]
    DebugCreate,

    #[cfg(debug_assertions)]
    #[command(name = "debug-edit", hide = true)]
    DebugEdit { id: String },
}

impl Opt {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Config { config } => {
                format!("config {}", config.subcommand_name())
            }
            Self::Register => "register".to_string(),
            Self::Login => "login".to_string(),
            Self::Unlock => "unlock".to_string(),
            Self::Unlocked => "unlocked".to_string(),
            Self::Sync => "sync".to_string(),
            Self::List { .. } => "list".to_string(),
            Self::Get { .. } => "get".to_string(),
            Self::Search { .. } => "search".to_string(),
            Self::Code { .. } => "code".to_string(),
            Self::Add { .. } => "add".to_string(),
            Self::Generate { .. } => "generate".to_string(),
            Self::Edit { .. } => "edit".to_string(),
            Self::Remove { .. } => "remove".to_string(),
            Self::History { .. } => "history".to_string(),
            Self::Tui => "tui".to_string(),
            Self::Lock => "lock".to_string(),
            Self::Purge => "purge".to_string(),
            Self::StopAgent => "stop-agent".to_string(),
            Self::GenCompletions { .. } => "gen-completions".to_string(),
            #[cfg(debug_assertions)]
            Self::DebugCreate => "debug-create".to_string(),
            #[cfg(debug_assertions)]
            Self::DebugEdit { .. } => "debug-edit".to_string(),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
    Nushell,
    Fig,
}

#[derive(Debug, clap::Parser)]
enum Config {
    #[command(about = "Show the values of all configuration settings")]
    Show,
    #[command(about = "Set a configuration option")]
    Set {
        #[arg(help = "Configuration key to set")]
        key: String,
        #[arg(help = "Value to set the configuration option to")]
        value: String,
    },
    #[command(about = "Reset a configuration option to its default")]
    Unset {
        #[arg(help = "Configuration key to unset")]
        key: String,
    },
}

impl Config {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Show => "show",
            Self::Set { .. } => "set",
            Self::Unset { .. } => "unset",
        }
        .to_string()
    }
}

// log messages can carry vault data, so escapes are stripped first
fn format_log(level: log::Level, msg: &str, width: Option<usize>) -> String {
    let out = format!("{level}: {}", commands::strip_unprintable(msg));
    match width {
        Some(w) => textwrap::fill(&out, w.saturating_sub(1)),
        None => out,
    }
}

fn main() {
    let opt = Opt::try_parse().unwrap_or_else(|e| {
        // clap always starts with the bare name, so add the lock here; only
        // the multi-line --version gets it, -V stays plain for scripts
        if e.kind() == clap::error::ErrorKind::DisplayVersion
            && e.to_string().lines().count() > 1
        {
            print!("🔐 {e}");
            std::process::exit(0);
        }
        e.exit()
    });

    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .format(|buf, record| {
        let width = terminal_size::terminal_size()
            .map(|(terminal_size::Width(w), _)| usize::from(w));
        writeln!(
            buf,
            "{}",
            format_log(record.level(), &record.args().to_string(), width)
        )
    })
    .init();

    let subcommand_name = opt.subcommand_name();
    let res = match opt {
        Opt::Config { config } => match config {
            Config::Show => commands::config_show(),
            Config::Set { key, value } => commands::config_set(&key, &value),
            Config::Unset { key } => commands::config_unset(&key),
        },
        Opt::Register => commands::register(),
        Opt::Login => commands::login(),
        Opt::Unlock => commands::unlock(),
        Opt::Unlocked => commands::unlocked(),
        Opt::Sync => commands::sync(),
        Opt::List {
            fields,
            raw,
            archived,
        } => commands::list(&fields, raw, archived),
        Opt::Get {
            find_args,
            field,
            full,
            raw,
            #[cfg(feature = "clipboard")]
            clipboard,
            list_fields,
            archived,
        } => commands::get(
            find_args.needle.clone(),
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            field.as_deref(),
            full,
            raw,
            #[cfg(feature = "clipboard")]
            clipboard,
            #[cfg(not(feature = "clipboard"))]
            false,
            find_args.ignorecase,
            list_fields,
            archived,
        ),
        Opt::Search {
            term,
            fields,
            folder,
            raw,
            archived,
        } => {
            commands::search(&term, &fields, folder.as_deref(), raw, archived)
        }
        Opt::Code {
            find_args,
            #[cfg(feature = "clipboard")]
            clipboard,
        } => commands::code(
            find_args.needle,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            #[cfg(feature = "clipboard")]
            clipboard,
            #[cfg(not(feature = "clipboard"))]
            false,
            find_args.ignorecase,
        ),
        Opt::Add {
            name,
            user,
            uri,
            folder,
        } => commands::add(
            &name,
            user.as_deref(),
            &uri.iter()
                // XXX not sure what the ui for specifying the match type
                // should be
                .map(|uri| (uri.clone(), None))
                .collect::<Vec<_>>(),
            folder.as_deref(),
        ),
        Opt::Generate {
            len,
            name,
            user,
            uri,
            folder,
            no_symbols,
            only_numbers,
            nonconfusables,
            diceware,
        } => {
            let ty = if no_symbols {
                rbw::pwgen::Type::NoSymbols
            } else if only_numbers {
                rbw::pwgen::Type::Numbers
            } else if nonconfusables {
                rbw::pwgen::Type::NonConfusables
            } else if diceware {
                rbw::pwgen::Type::Diceware
            } else {
                rbw::pwgen::Type::AllChars
            };
            commands::generate(
                name.as_deref(),
                user.as_deref(),
                &uri.iter()
                    // XXX not sure what the ui for specifying the match type
                    // should be
                    .map(|uri| (uri.clone(), None))
                    .collect::<Vec<_>>(),
                folder.as_deref(),
                len,
                ty,
            )
        }
        Opt::Edit { find_args } => commands::edit(
            find_args.needle,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.ignorecase,
        ),
        Opt::Remove { find_args } => commands::remove(
            find_args.needle,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.ignorecase,
        ),
        Opt::History { find_args } => commands::history(
            find_args.needle,
            find_args.user.as_deref(),
            find_args.folder.as_deref(),
            find_args.ignorecase,
        ),
        Opt::Tui => tui::run(),
        Opt::Lock => commands::lock(),
        Opt::Purge => commands::purge(),
        Opt::StopAgent => commands::stop_agent(),
        #[cfg(debug_assertions)]
        Opt::DebugCreate => debug_create(),
        #[cfg(debug_assertions)]
        Opt::DebugEdit { id } => debug_edit(&id),
        Opt::GenCompletions { shell } => {
            match shell {
                CompletionShell::Bash => {
                    completions(clap_complete::Shell::Bash);
                    println!("{}", include_str!("completion/rbw.bash"));
                }
                CompletionShell::Fish => {
                    completions(clap_complete::Shell::Fish);
                    println!("{}", include_str!("completion/rbw.fish"));
                }
                CompletionShell::Zsh => {
                    let script = completion_script(clap_complete::Shell::Zsh);
                    let script = String::from_utf8_lossy(&script);
                    print!("{}", without_zsh_ending(&script));
                    println!("{}", include_str!("completion/rbw.zsh"));
                }
                CompletionShell::Powershell => {
                    completions(clap_complete::Shell::PowerShell);
                }
                CompletionShell::Elvish => {
                    completions(clap_complete::Shell::Elvish);
                }
                CompletionShell::Nushell => {
                    completions(clap_complete_nushell::Nushell);
                }
                CompletionShell::Fig => completions(clap_complete_fig::Fig),
            }
            Ok(())
        }
    }
    .with_context(|| format!("rbw {subcommand_name}"));

    if let Err(e) = res {
        eprintln!("{}", commands::strip_unprintable(&format!("{e:#}")));
        std::process::exit(1);
    }
}

fn completion_script(generator: impl clap_complete::Generator) -> Vec<u8> {
    let mut script = Vec::new();
    clap_complete::generate(
        generator,
        &mut Opt::command(),
        "rbw",
        &mut script,
    );
    script
}

fn completions(generator: impl clap_complete::Generator) {
    std::io::stdout()
        .write_all(&completion_script(generator))
        .expect("failed to write completion script");
}

// answers the first Tab with generic matches and file names; rbw.zsh ends the script instead
const ZSH_ENDING: &str = r#"
if [ "$funcstack[1]" = "_rbw" ]; then
    _rbw "$@"
else
    compdef _rbw rbw
fi
"#;

fn without_zsh_ending(script: &str) -> &str {
    script.strip_suffix(ZSH_ENDING).unwrap_or(script)
}

#[cfg(debug_assertions)]
fn debug_create() -> anyhow::Result<()> {
    let debug: draft::DebugDraft = serde_json::from_reader(std::io::stdin())
        .context("failed to parse the draft from stdin")?;
    let draft = draft::Draft::try_from(debug)?;
    commands::unlock()?;
    let created = commands::create(&draft)?;
    if let Some(id) = created.id {
        println!("{id}");
    }
    actions::sync()
}

#[cfg(debug_assertions)]
fn debug_edit(id: &str) -> anyhow::Result<()> {
    let debug: draft::DebugDraft = serde_json::from_reader(std::io::stdin())
        .context("failed to parse the draft from stdin")?;
    let new = draft::Draft::try_from(debug)?;
    commands::unlock()?;
    let opened = commands::edit_open(id, false, commands::EDIT_HINT)?;
    anyhow::ensure!(
        new.kind == opened.draft.kind,
        "the draft's kind does not match the item's"
    );
    let updated = commands::update(id, &opened.cipher, &opened.draft, &new)?;
    println!(
        "{}",
        if updated.changed {
            "saved"
        } else {
            "no changes"
        }
    );
    actions::sync()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_log_strips() {
        let out = format_log(log::Level::Warn, "a\x1b]0;x\x07b", Some(80));
        assert!(!out.contains('\x1b') && !out.contains('\x07'));
        assert!(out.starts_with("WARN: "));
    }

    #[test]
    fn test_zsh_script_ending() {
        let script = completion_script(clap_complete::Shell::Zsh);
        let script = String::from_utf8(script).unwrap();
        let ours = without_zsh_ending(&script);
        assert_eq!(
            format!("{ours}{ZSH_ENDING}"),
            script,
            "clap_complete changed the end of its zsh script: update ZSH_ENDING"
        );
        assert!(ours.starts_with("#compdef rbw"));
        assert!(!ours.contains("compdef _rbw rbw"));
        assert_eq!(without_zsh_ending("other"), "other");
    }
}
