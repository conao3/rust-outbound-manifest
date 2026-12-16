use std::{ffi::OsString, io, path::Path};

use clap::{builder::ValueRange, Arg, Command};

use crate::{
    error::{parameter, Result},
    files,
};

pub fn pascal_case(kebab: &str) -> String {
    kebab
        .split('-')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().chain(chars).collect(),
                None => String::new(),
            }
        })
        .collect()
}

/// Reads a `file://` path; standard input is read from the inherited descriptor, because
/// reopening `/dev/stdin` fails with `Permission denied` when stdin is a pipe owned by sshd.
fn read_paramfile(path: &str) -> std::io::Result<String> {
    if matches!(path, "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") {
        return files::read_bounded(io::stdin().lock(), files::MAX_INPUT_BYTES)
            .and_then(files::utf8);
    }
    files::read_path(Path::new(path)).and_then(files::utf8)
}

fn expand_file_value(value: &str) -> Result<Option<String>> {
    let Some(path) = value.strip_prefix("file://") else {
        return Ok(None);
    };
    read_paramfile(path).map(Some).map_err(|error| {
        parameter(format!(
            "Error parsing parameter: Unable to load paramfile {value}: {error}"
        ))
    })
}

fn find_long<'a>(command: &'a Command, name: &str) -> Option<&'a Arg> {
    command
        .get_arguments()
        .find(|arg| arg.get_long() == Some(name))
}

fn value_range(arg: &Arg) -> ValueRange {
    arg.get_num_args().unwrap_or_else(|| {
        if arg.get_action().takes_values() {
            ValueRange::SINGLE
        } else {
            ValueRange::EMPTY
        }
    })
}

/// Expand file references only in recognized option values, never as CLI syntax.
pub fn prepare(root: &Command, raw: Vec<OsString>) -> Result<Vec<String>> {
    let args = raw
        .into_iter()
        .map(|token| {
            token
                .into_string()
                .map_err(|token| parameter(format!("argument is not UTF-8: {token:?}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut args = args.into_iter().peekable();
    let mut argv: Vec<_> = args.next().into_iter().collect();
    let mut command = root;
    while let Some(token) = args.next() {
        if token == "--" {
            argv.push(token);
            argv.extend(args);
            break;
        }
        if let Some(option) = token.strip_prefix("--") {
            let (name, inline) = option
                .split_once('=')
                .map_or((option, None), |(name, value)| (name, Some(value)));
            if let Some(arg) = find_long(command, name) {
                let range = value_range(arg);
                if range.takes_values() {
                    let mut taken = 0;
                    let mut attached = inline.is_some();
                    let option_index = argv.len();
                    if let Some(value) = inline {
                        let value = expand_file_value(value)?.unwrap_or_else(|| value.to_owned());
                        argv.push(format!("--{name}={value}"));
                        taken += 1;
                    } else {
                        argv.push(token.clone());
                    }
                    while taken < range.max_values()
                        && args.peek().is_some_and(|value| {
                            value == "-"
                                || !value.starts_with('-')
                                || (value != "--" && arg.is_allow_hyphen_values_set())
                        })
                    {
                        let value = args.next().expect("peeked at an argument");
                        let expanded = expand_file_value(&value)?;
                        if attached || expanded.is_some() {
                            // Clap finishes an occurrence at an attached value, so
                            // remaining list values need their own occurrences.
                            attached = true;
                            let value = format!("--{name}={}", expanded.unwrap_or(value));
                            if taken == 0 {
                                argv[option_index] = value;
                            } else {
                                // List options accept one or more values and can repeat.
                                argv.push(value);
                            }
                        } else {
                            argv.push(value);
                        }
                        taken += 1;
                    }
                    continue;
                }
            }
        } else if let Some(subcommand) = command.find_subcommand(&token) {
            command = subcommand;
        } else if token == "help" && !command.has_subcommands() {
            argv.push("--help".to_string());
            continue;
        }
        argv.push(token);
    }
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pascal_case_joins_kebab_words() {
        assert_eq!(pascal_case("manifest-file"), "ManifestFile");
        assert_eq!(pascal_case("cc"), "Cc");
    }
}
