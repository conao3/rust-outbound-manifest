use clap::ValueEnum;
use outbound_manifest::error::{other, Result};
use serde_json::Value;
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Json,
    Text,
    Table,
}

pub struct Response {
    pub value: Value,
    pub text: Option<String>,
}

pub fn render(title: &str, response: Response, format: OutputFormat) -> Result<String> {
    let value = response.value;
    Ok(match format {
        OutputFormat::Json => {
            let mut out =
                serde_json::to_string_pretty(&value).map_err(|error| other(error.to_string()))?;
            out.push('\n');
            out
        }
        OutputFormat::Text => match response.text {
            Some(text) => text,
            None => {
                let mut out = String::new();
                text(&value, None, &mut out);
                out
            }
        },
        OutputFormat::Table => {
            let mut out = String::new();
            table(title, &value, &mut out);
            out
        }
    })
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(string) => string.clone(),
        other => other.to_string(),
    }
}

fn is_scalar(value: &Value) -> bool {
    !matches!(value, Value::Array(_) | Value::Object(_))
}

fn sanitize_tsv(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

fn sanitize_inline(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\t' {
            out.push_str("    ");
        } else if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn line(label: Option<&str>, values: Vec<String>, out: &mut String) {
    let mut fields = Vec::new();
    if let Some(label) = label {
        fields.push(sanitize_tsv(&label.to_uppercase()));
    }
    fields.extend(values.into_iter().map(|value| sanitize_tsv(&value)));
    out.push_str(&fields.join("\t"));
    out.push('\n');
}

fn text(value: &Value, label: Option<&str>, out: &mut String) {
    match value {
        Value::Object(map) => {
            let scalars: Vec<String> = map
                .values()
                .filter(|value| is_scalar(value))
                .map(scalar)
                .collect();
            if !scalars.is_empty() {
                line(label, scalars, out);
            }
            for (key, value) in map.iter().filter(|(_, value)| !is_scalar(value)) {
                text(value, Some(key), out);
            }
        }
        Value::Array(items) if items.iter().all(is_scalar) => {
            if !items.is_empty() {
                line(label, items.iter().map(scalar).collect(), out);
            }
        }
        Value::Array(items) => {
            for item in items {
                text(item, label, out);
            }
        }
        value => line(label, vec![scalar(value)], out),
    }
}

fn cell_lines(value: &Value) -> Vec<String> {
    let rendered = match value {
        Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join("\n"),
        value => scalar(value),
    };
    let normalized = rendered.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = normalized.lines().map(sanitize_inline).collect();
    if lines.is_empty() {
        vec![String::new()]
    } else {
        lines
    }
}

fn pad(value: &str, width: usize) -> String {
    format!("{value}{}", " ".repeat(width.saturating_sub(value.width())))
}

fn table(title: &str, value: &Value, out: &mut String) {
    let title = sanitize_inline(title);
    match value {
        Value::Object(map) => {
            let rows: Vec<(String, Vec<String>)> = map
                .iter()
                .filter(|(_, value)| {
                    is_scalar(value)
                        || matches!(value, Value::Array(items) if items.iter().all(is_scalar))
                })
                .map(|(key, value)| (sanitize_inline(key), cell_lines(value)))
                .collect();
            let key_width = rows.iter().map(|(key, _)| key.width()).max().unwrap_or(0);
            let value_width = rows
                .iter()
                .flat_map(|(_, lines)| lines.iter().map(|line| line.width()))
                .max()
                .unwrap_or(0);
            let inner = (key_width + value_width + 5).max(title.width() + 2);
            let value_width = inner - key_width - 5;
            out.push_str(&format!("{}\n", "-".repeat(inner + 2)));
            let left = (inner - title.width()) / 2;
            out.push_str(&format!(
                "|{}{}{}|\n",
                " ".repeat(left),
                title,
                " ".repeat(inner - title.width() - left)
            ));
            if rows.is_empty() {
                out.push_str(&format!("+{}+\n", "-".repeat(inner)));
            } else {
                let border = format!(
                    "+{}+{}+\n",
                    "-".repeat(key_width + 2),
                    "-".repeat(value_width + 2)
                );
                out.push_str(&border);
                for (key, lines) in &rows {
                    for (index, line) in lines.iter().enumerate() {
                        let key = if index == 0 { key.as_str() } else { "" };
                        out.push_str(&format!(
                            "| {} | {} |\n",
                            pad(key, key_width),
                            pad(line, value_width)
                        ));
                    }
                }
                out.push_str(&border);
            }
            for (key, value) in map.iter().filter(|(_, value)| match value {
                Value::Object(_) => true,
                Value::Array(items) => !items.iter().all(is_scalar),
                _ => false,
            }) {
                table(key, value, out);
            }
        }
        Value::Array(items) if !items.iter().all(is_scalar) => {
            for item in items {
                table(&title, item, out);
            }
        }
        value => {
            let lines = cell_lines(value);
            let width = lines
                .iter()
                .map(|line| line.width())
                .max()
                .unwrap_or(0)
                .max(title.width());
            out.push_str(&format!("{}\n", "-".repeat(width + 4)));
            out.push_str(&format!("| {} |\n", pad(&title, width)));
            out.push_str(&format!("+{}+\n", "-".repeat(width + 2)));
            for line in lines {
                out.push_str(&format!("| {} |\n", pad(&line, width)));
            }
            out.push_str(&format!("+{}+\n", "-".repeat(width + 2)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn text_puts_scalars_on_one_line_and_lists_under_their_key() {
        let value = json!({
            "Channel": "email",
            "Sealed": false,
            "Attachments": [{"Path": "a.pdf", "Bytes": 3}],
            "To": ["a@example.com", "b@example.com"],
        });
        let mut out = String::new();
        text(&value, None, &mut out);
        assert_eq!(
            out,
            "email\tFalse\nATTACHMENTS\ta.pdf\t3\nTO\ta@example.com\tb@example.com\n"
        );
    }

    #[test]
    fn table_aligns_wide_characters() {
        let mut out = String::new();
        table("Review", &json!({"Body": "本文\nab"}), &mut out);
        let rows: Vec<&str> = out
            .lines()
            .filter(|line| line.matches('|').count() == 3)
            .collect();
        assert_eq!(rows.len(), 2, "{out}");
        assert!(rows[0].contains("本文"), "{out}");
        assert!(rows[1].contains("ab"), "{out}");
        let widths: Vec<usize> = out.lines().map(UnicodeWidthStr::width).collect();
        assert!(widths.windows(2).all(|pair| pair[0] == pair[1]), "{out}");
    }

    #[test]
    fn table_closes_empty_scalar_object_and_normalizes_carriage_returns() {
        let mut empty_out = String::new();
        table("Empty", &json!({}), &mut empty_out);
        let lines: Vec<&str> = empty_out.lines().collect();
        assert_eq!(lines.len(), 3, "{empty_out}");
        assert!(lines[2].starts_with('+') && lines[2].ends_with('+'));
        let widths: Vec<usize> = lines.iter().map(|l| UnicodeWidthStr::width(*l)).collect();
        assert!(
            widths.windows(2).all(|pair| pair[0] == pair[1]),
            "{empty_out}"
        );

        let mut cr_out = String::new();
        table("CR", &json!({"Body": "first\rsecond\tcol"}), &mut cr_out);
        assert!(!cr_out.contains('\r'));
        assert!(!cr_out.contains('\t'));
        let cr_widths: Vec<usize> = cr_out.lines().map(UnicodeWidthStr::width).collect();
        assert!(
            cr_widths.windows(2).all(|pair| pair[0] == pair[1]),
            "{cr_out}"
        );
    }

    #[test]
    fn text_sanitizes_tabs_and_newlines_in_tsv_fields() {
        let mut out = String::new();
        text(&json!({"Context": "a\tb\nc\rd"}), None, &mut out);
        assert_eq!(out, "a b c d\n");
    }

    mod pbt {
        use super::*;
        use proptest::prelude::*;

        fn flat_cell_strategy() -> impl Strategy<Value = Value> {
            prop_oneof![
                Just(Value::Null),
                any::<bool>().prop_map(Value::Bool),
                any::<i64>().prop_map(|n| Value::Number(n.into())),
                any::<String>().prop_map(Value::String),
                prop::collection::vec(any::<String>().prop_map(Value::String), 0..4)
                    .prop_map(Value::Array),
            ]
        }

        fn single_box_value_strategy() -> impl Strategy<Value = Value> {
            prop_oneof![
                flat_cell_strategy(),
                prop::collection::btree_map(any::<String>(), flat_cell_strategy(), 0..6).prop_map(
                    |entries| {
                        let map: serde_json::Map<String, Value> = entries.into_iter().collect();
                        Value::Object(map)
                    }
                ),
            ]
        }

        proptest! {
            #[test]
            fn table_preserves_constant_width_for_arbitrary_unicode_and_controls(
                title in any::<String>(),
                value in single_box_value_strategy(),
            ) {
                let mut out = String::new();
                table(&title, &value, &mut out);
                prop_assert!(out.ends_with('\n'));
                prop_assert!(!out.contains('\r'));
                prop_assert!(!out.contains('\t'));
                let widths: Vec<usize> = out.lines().map(UnicodeWidthStr::width).collect();
                prop_assert!(widths.len() >= 3);
                prop_assert!(
                    widths.windows(2).all(|pair| pair[0] == pair[1]),
                    "inconsistent line widths {:?} in:\n{}",
                    widths,
                    out
                );
            }
        }
    }
}
