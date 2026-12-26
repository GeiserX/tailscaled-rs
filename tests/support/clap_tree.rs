//! The command line of a binary as text, one line for each command, flag and argument.
//!
//! The clap types are private to the two binaries, so each binary has a unit test that calls [`check`].
//! `tests/contract_cli.rs` makes sure that both still do.
//!
//! What a line does not show: the help text, and what `tnet` changes in the arguments before clap reads
//! them (`tests/golden/cli-tnet-go-spellings.txt` shows that).

use std::any::TypeId;

use clap::{Arg, ArgAction, Command};

#[path = "golden.rs"]
pub(crate) mod golden;

/// Compare the tree of `cmd` with `tests/golden/cli-<name>.txt`.
#[track_caller]
pub(crate) fn check(mut cmd: Command) {
    // Adds what clap itself adds, such as `--version`.
    cmd.build();
    let name = cmd.get_name().to_owned();
    let mut lines = vec![
        "# Every command, flag and argument. `hidden`: not in --help. `bare`: the value of a flag"
            .to_owned(),
        "# without one. `repeats`: the flag can be given again. `replaces`: the flag makes an earlier"
            .to_owned(),
        "# other flag void. `splits`: one value is a list. Each command also takes -h, --help."
            .to_owned(),
    ];
    describe(&cmd, &name, true, &mut lines);
    golden::check(&format!("cli-{name}.txt"), &(lines.join("\n") + "\n"));
}

fn describe(cmd: &Command, path: &str, root: bool, lines: &mut Vec<String>) {
    let mut line = path.to_owned();
    let visible: Vec<&str> = cmd.get_visible_aliases().collect();
    for alias in cmd.get_all_aliases() {
        let hidden = if visible.contains(&alias) {
            ""
        } else {
            "hidden "
        };
        line += &format!("  {hidden}alias={alias}");
    }
    for (set, word) in [
        (cmd.is_hide_set(), "hidden"),
        (cmd.is_subcommand_required_set(), "needs-subcommand"),
        (cmd.is_allow_external_subcommands_set(), "any-subcommand"),
        (
            cmd.is_args_conflicts_with_subcommands_set(),
            "flags-or-subcommand",
        ),
        (
            !cmd.get_arguments()
                .any(|a| matches!(a.get_action(), ArgAction::Help)),
            "no-help",
        ),
    ] {
        if set {
            line += &format!("  {word}");
        }
    }
    lines.push(line);

    // Every struct of flags is a group; only one with a rule shows.
    let mut groups = Vec::new();
    for group in cmd.get_groups() {
        let rule = match (group.is_required_set(), group.clone().is_multiple()) {
            (true, false) => "one of",
            (true, true) => "one or more of",
            (false, false) => "at most one of",
            (false, true) => "",
        };
        if !rule.is_empty() {
            let mut args: Vec<&Arg> = cmd
                .get_arguments()
                .filter(|a| group.get_args().any(|id| id == a.get_id()))
                .collect();
            args.sort_by_key(|a| spelling(a));
            groups.push(format!("{path}  {rule} {}", spellings(&args)));
        }
    }
    groups.sort();
    lines.extend(groups);

    let mut args: Vec<String> = cmd
        .get_arguments()
        .filter(|a| !matches!(a.get_action(), ArgAction::Help))
        // A global flag is on every command below; the root has its line.
        .filter(|a| root || !a.is_global_set())
        .map(|a| format!("{path} {}", describe_arg(cmd, a)))
        .collect();
    args.sort();
    lines.extend(args);

    let mut subcommands: Vec<&Command> = cmd.get_subcommands().collect();
    subcommands.sort_by_key(|c| c.get_name());
    for sub in subcommands {
        // clap's own `help` repeats the whole tree.
        if sub.get_name() != "help" {
            describe(sub, &format!("{path} {}", sub.get_name()), false, lines);
        }
    }
}

/// The name a user types, or `<NAME>` for an argument without a flag.
fn spelling(arg: &Arg) -> String {
    match (arg.get_long(), arg.get_short()) {
        (Some(long), Some(short)) => format!("--{long} -{short}"),
        (Some(long), None) => format!("--{long}"),
        (None, Some(short)) => format!("-{short}"),
        (None, None) => {
            let names = arg.get_value_names().unwrap_or_default();
            format!("<{}>", names.join(" "))
        }
    }
}

fn describe_arg(cmd: &Command, arg: &Arg) -> String {
    let mut line = spelling(arg);
    if let Some(index) = arg.get_index() {
        line = format!("#{index} {line}");
    }
    let long = arg.get_visible_aliases().unwrap_or_default();
    for alias in arg.get_all_aliases().unwrap_or_default() {
        let hidden = if long.contains(&alias) { "" } else { "hidden " };
        line += &format!("  {hidden}alias=--{alias}");
    }
    let short = arg.get_visible_short_aliases().unwrap_or_default();
    for alias in arg.get_all_short_aliases().unwrap_or_default() {
        let hidden = if short.contains(&alias) {
            ""
        } else {
            "hidden "
        };
        line += &format!("  {hidden}alias=-{alias}");
    }
    let takes_value = arg.get_num_args().is_some_and(|n| n.takes_values());
    if takes_value {
        line += &format!("  type={}", value_type(arg));
        let count = arg.get_num_args().expect("checked above").to_string();
        if !count.is_empty() && count != "1" {
            line += &format!("  values={count}");
        }
        if let (false, Some(names)) = (arg.is_positional(), arg.get_value_names()) {
            line += &format!("  shown={}", names.join(" "));
        }
    } else {
        line += "  switch";
    }
    if !matches!(arg.get_action(), ArgAction::Set | ArgAction::SetTrue) {
        line += &format!("  action={:?}", arg.get_action());
    }
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    // Every switch is off unless it is given.
    if !defaults.is_empty() && (takes_value || defaults != ["false"]) {
        line += &format!("  default={}", defaults.join(","));
    }
    if let Some(bare) = value_if_bare(cmd, arg) {
        line += &format!("  bare={bare}");
    }
    let mut conflicts: Vec<String> = cmd
        .get_arg_conflicts_with(arg)
        .into_iter()
        .map(|other| spelling(other).replace(' ', "/"))
        .collect();
    conflicts.sort();
    if !conflicts.is_empty() {
        line += &format!("  not-with={}", conflicts.join(","));
    }
    let needs = named_in(cmd, arg, "requires", "r_ifs");
    if !needs.is_empty() {
        line += &format!("  needs={}", spellings(&needs));
    }
    let (itself, others): (Vec<&Arg>, Vec<&Arg>) = named_in(cmd, arg, "overrides", "groups")
        .into_iter()
        .partition(|other| other.get_id() == arg.get_id());
    if !others.is_empty() {
        line += &format!("  replaces={}", spellings(&others));
    }
    if let Some(delimiter) = arg.get_value_delimiter() {
        line += &format!("  splits={delimiter:?}");
    }
    for (set, word) in [
        (arg.is_required_set(), "required"),
        (arg.is_global_set(), "global"),
        (arg.is_require_equals_set(), "needs-equals"),
        (arg.is_allow_hyphen_values_set(), "takes-dashes"),
        (arg.is_trailing_var_arg_set(), "takes-the-rest"),
        (arg.is_last_set(), "after-dashes"),
        (!itself.is_empty() || repeats(cmd, arg), "repeats"),
        (arg.is_hide_set(), "hidden"),
    ] {
        if set {
            line += &format!("  {word}");
        }
    }
    line
}

fn value_type(arg: &Arg) -> String {
    let choices: Vec<String> = arg
        .get_possible_values()
        .iter()
        .map(|v| v.get_name().to_owned())
        .collect();
    let id = arg.get_value_parser().type_id();
    for (known, name) in [
        (TypeId::of::<bool>(), "bool"),
        (TypeId::of::<String>(), "text"),
        (TypeId::of::<std::path::PathBuf>(), "path"),
        (TypeId::of::<u8>(), "u8"),
        (TypeId::of::<u16>(), "u16"),
        (TypeId::of::<u32>(), "u32"),
        (TypeId::of::<u64>(), "u64"),
        (TypeId::of::<usize>(), "usize"),
        (TypeId::of::<i32>(), "i32"),
        (TypeId::of::<i64>(), "i64"),
        (TypeId::of::<f64>(), "f64"),
        (TypeId::of::<std::time::Duration>(), "duration"),
        (TypeId::of::<std::net::IpAddr>(), "ip"),
    ] {
        if id == known {
            // `true` and `false` are the choices of every `bool`.
            return if choices.is_empty() || name == "bool" {
                name.to_owned()
            } else {
                format!("{name}  choices={}", choices.join("|"))
            };
        }
    }
    if choices.is_empty() {
        "other".to_owned()
    } else {
        choices.join("|")
    }
}

/// What a flag with an optional value gets when it is given without one. clap has no getter for it,
/// so this parses the flag.
fn value_if_bare(cmd: &Command, arg: &Arg) -> Option<String> {
    let long = arg.get_long()?;
    if !arg.get_action().takes_values() || arg.get_num_args()?.min_values() > 0 {
        return None;
    }
    let matches = cmd
        .clone()
        .ignore_errors(true)
        .try_get_matches_from(["x".to_owned(), format!("--{long}")])
        .ok()?;
    let raw = matches.get_raw(arg.get_id().as_str())?;
    let raw: Vec<_> = raw.map(|v| v.to_string_lossy().into_owned()).collect();
    Some(raw.join(","))
}

/// The arguments that one field of `arg` names. clap has no getter for these fields, but `Debug` shows
/// them. `next` is the field after it.
fn named_in<'a>(cmd: &'a Command, arg: &Arg, field: &str, next: &str) -> Vec<&'a Arg> {
    // Without the help, which is free text.
    let text = format!(
        "{:?}",
        arg.clone().help(None::<&str>).long_help(None::<&str>)
    );
    let ids = text
        .split_once(&format!(", {field}: ["))
        .and_then(|(_, rest)| rest.split_once(&format!("], {next}: ")))
        .unwrap_or_else(|| panic!("clap no longer shows `{field}`: {text}"))
        .0;
    let mut args: Vec<&Arg> = ids
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|id| {
            cmd.get_arguments()
                .find(|other| other.get_id() == id)
                .unwrap_or_else(|| panic!("no argument {id:?} in {text}"))
        })
        .collect();
    args.sort_by_key(|other| spelling(other));
    args
}

fn spellings(args: &[&Arg]) -> String {
    let args: Vec<String> = args.iter().map(|a| spelling(a).replace(' ', "/")).collect();
    args.join(",")
}

/// Whether a flag that needs no value can be given twice, for whatever reason.
fn repeats(cmd: &Command, arg: &Arg) -> bool {
    let Some(long) = arg.get_long() else {
        return false;
    };
    if arg.get_num_args().is_some_and(|n| n.min_values() > 0) {
        return false;
    }
    let flag = format!("--{long}");
    let twice = cmd
        .clone()
        .try_get_matches_from(["x".to_owned(), flag.clone(), flag]);
    match twice {
        Ok(_) => true,
        Err(e) => e.kind() != clap::error::ErrorKind::ArgumentConflict,
    }
}
