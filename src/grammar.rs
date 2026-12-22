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
fn read_paramfile(path: &str, stdin_consumed: &mut bool) -> Result<String> {
    if matches!(path, "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") {
        if *stdin_consumed {
            return Err(parameter(
                "Error parsing parameter: standard input cannot be read more than once in a single command",
            ));
        }
        *stdin_consumed = true;
        return files::read_bounded(io::stdin().lock(), files::MAX_INPUT_BYTES)
            .and_then(files::utf8)
            .map_err(|error| {
                parameter(format!(
                    "Error parsing parameter: Unable to load paramfile file://{path}: {error}"
                ))
            });
    }
    files::read_path(Path::new(path))
        .and_then(files::utf8)
        .map_err(|error| {
            parameter(format!(
                "Error parsing parameter: Unable to load paramfile file://{path}: {error}"
            ))
        })
}

fn expand_file_value(value: &str, stdin_consumed: &mut bool) -> Result<Option<String>> {
    let Some(path) = value.strip_prefix("file://") else {
        return Ok(None);
    };
    read_paramfile(path, stdin_consumed).map(Some)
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

/// Expand file references in recognized option values and report whether stdin was consumed.
pub fn prepare(root: &Command, raw: Vec<OsString>) -> Result<(Vec<String>, bool)> {
    let args = raw
        .into_iter()
        .map(|token| {
            token
                .into_string()
                .map_err(|token| parameter(format!("argument is not UTF-8: {token:?}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut stdin_consumed = false;
    let mut args = args.into_iter().peekable();
    let mut argv: Vec<_> = args.next().into_iter().collect();
    let mut command = root;
    let mut saw_non_subcommand = false;
    while let Some(token) = args.next() {
        if token == "--" {
            argv.push(token);
            argv.extend(args);
            break;
        }
        if let Some(option) = token.strip_prefix("--") {
            saw_non_subcommand = true;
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
                        let value = expand_file_value(value, &mut stdin_consumed)?
                            .unwrap_or_else(|| value.to_owned());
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
                        let expanded = expand_file_value(&value, &mut stdin_consumed)?;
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
        } else if !saw_non_subcommand
            && token == "help"
            && !command.has_subcommands()
            && args.peek().is_none()
        {
            argv.push("--help".to_string());
            continue;
        } else {
            saw_non_subcommand = true;
        }
        argv.push(token);
    }
    Ok((argv, stdin_consumed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};
    use proptest::prelude::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn pascal_case_joins_kebab_words() {
        assert_eq!(pascal_case("manifest-file"), "ManifestFile");
        assert_eq!(pascal_case("cc"), "Cc");
    }

    #[test]
    fn prepare_rejects_non_utf8_arguments() {
        let mut root = crate::Cli::command();
        root.build();
        let err = prepare(
            &root,
            vec![
                OsString::from("outbound-manifest"),
                OsString::from_vec(vec![0xff]),
            ],
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 252);
        assert!(err.message().contains("not UTF-8"));
    }

    #[test]
    fn prepare_rewrites_help_only_as_standalone_leaf_token() {
        let mut root =
            Command::new("outbound-manifest").subcommand(Command::new("manifest").subcommand(
                Command::new("check-manifest").arg(Arg::new("manifest-file").long("manifest-file")),
            ));
        root.build();
        let to_os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        let (standalone, _) = prepare(
            &root,
            to_os(&["outbound-manifest", "manifest", "check-manifest", "help"]),
        )
        .unwrap();
        assert_eq!(
            standalone,
            vec!["outbound-manifest", "manifest", "check-manifest", "--help"]
        );

        let (trailing, _) = prepare(
            &root,
            to_os(&[
                "outbound-manifest",
                "manifest",
                "check-manifest",
                "--manifest-file",
                "m.json",
                "help",
            ]),
        )
        .unwrap();
        assert_eq!(trailing.last().unwrap(), "help");
    }

    fn adversarial_value_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            "--[a-zA-Z0-9=_/-]{0,24}",
            "-[a-zA-Z0-9=_/-]{0,24}",
            "=[a-zA-Z0-9=_/-]{0,24}",
            "file://[a-zA-Z0-9._/-]{0,24}",
            Just("help".to_string()),
            Just("--help".to_string()),
            Just("--".to_string()),
            Just("-".to_string()),
            any::<String>(),
        ]
    }

    proptest! {
        #[test]
        fn prepare_treats_file_values_as_literals_without_flag_injection(
            context_val in adversarial_value_strategy(),
            recipient_val in adversarial_value_strategy(),
            inline_eq in any::<bool>(),
        ) {
            let dir = tempfile::tempdir().unwrap();
            let ctx_path = dir.path().join("ctx.txt");
            let rec_path = dir.path().join("rec.txt");
            std::fs::write(&ctx_path, &context_val).unwrap();
            std::fs::write(&rec_path, &recipient_val).unwrap();

            let mut root = crate::Cli::command();
            root.build();

            let ctx_ref = format!("file://{}", ctx_path.display());
            let rec_ref = format!("file://{}", rec_path.display());
            let mut raw = vec![
                OsString::from("outbound-manifest"),
                OsString::from("manifest"),
                OsString::from("create-manifest"),
                OsString::from("--manifest-file"),
                OsString::from("m.json"),
                OsString::from("--channel"),
                OsString::from("slack"),
            ];
            if inline_eq {
                raw.push(OsString::from(format!("--context={ctx_ref}")));
            } else {
                raw.push(OsString::from("--context"));
                raw.push(OsString::from(ctx_ref));
            }
            raw.extend([
                OsString::from("--to"),
                OsString::from("first"),
                OsString::from(rec_ref),
                OsString::from("third"),
                OsString::from("--body-file"),
                OsString::from("body.md"),
            ]);

            let (argv, stdin_used) = prepare(&root, raw).unwrap();
            prop_assert!(!stdin_used);
            let parsed = crate::Cli::try_parse_from(&argv).unwrap();
            let crate::Command::Manifest(crate::ManifestCommand::Create(args)) = parsed.command else {
                prop_assert!(false, "unexpected command variant");
                unreachable!();
            };
            prop_assert_eq!(args.context, context_val);
            prop_assert_eq!(args.to, vec!["first".to_string(), recipient_val, "third".to_string()]);
        }
    }
}
