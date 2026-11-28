//! `{"$file": "<path>"}` argument references: a top-level argument whose value names a file is
//! replaced with the file's text before the call runs, so large inputs (a raw request, an
//! `OpenAPI` document, a wordlist) never pass through the model.

use std::io::Read;
use std::path::{Path, PathBuf};

use rmcp::model::JsonObject;
use serde_json::Value;

use super::error::{Code, ToolError};

/// Largest file a reference may name.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The key naming the file.
const FILE_KEY: &str = "$file";
/// The optional key asking for the file as an array of non-empty lines.
const LINES_KEY: &str = "lines";

/// Replaces every top-level `{"$file": path}` (optionally with `"lines": true`) in `arguments`
/// with the file's content: a string byte for byte (CR/LF kept), or with `lines` an array of its
/// non-empty lines without line endings. A relative path is read from the working directory
/// (the target folder). Nested values are left as they are. Each replacement adds a note.
pub fn inline_files(
    arguments: &mut Option<JsonObject>,
    notes: &mut Vec<String>,
) -> Result<(), ToolError> {
    let Some(arguments) = arguments.as_mut() else {
        return Ok(());
    };
    for (param, value) in arguments.iter_mut() {
        let Some(reference) = value.as_object().filter(|o| o.contains_key(FILE_KEY)) else {
            continue;
        };
        if reference.keys().any(|k| k != FILE_KEY && k != LINES_KEY) {
            return Err(invalid(
                param,
                format!("{param}: a file reference takes only \"$file\" and \"lines\""),
            ));
        }
        let Some(path) = reference.get(FILE_KEY).and_then(Value::as_str) else {
            return Err(invalid(
                param,
                format!("{param}: \"$file\" must be a path string"),
            ));
        };
        let lines = match reference.get(LINES_KEY) {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(invalid(
                    param,
                    format!("{param}: \"lines\" must be true or false"),
                ));
            }
        };
        let (shown, content) = read(param, path)?;
        notes.push(format!(
            "read {param} from {} ({} bytes)",
            shown.display(),
            content.len()
        ));
        *value = if lines {
            Value::Array(
                content
                    .split('\n')
                    .map(|line| line.strip_suffix('\r').unwrap_or(line))
                    .filter(|line| !line.is_empty())
                    .map(|line| Value::String(line.to_owned()))
                    .collect(),
            )
        } else {
            Value::String(content)
        };
    }
    Ok(())
}

/// The resolved path and its UTF-8 text.
fn read(param: &str, path: &str) -> Result<(PathBuf, String), ToolError> {
    let given = Path::new(path);
    let resolved = if given.is_absolute() {
        given.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| invalid(param, format!("{param}: cannot read {path}: {e}")))?
            .join(given)
    };
    let shown = resolved.display();
    let cannot = |e: std::io::Error| invalid(param, format!("{param}: cannot read {shown}: {e}"));
    let too_big = |size: u64| {
        invalid(
            param,
            format!("{param}: {shown} is {size} bytes, over the {MAX_FILE_BYTES}-byte limit"),
        )
    };
    // Checked before opening: opening a FIFO blocks, and a device or the gateway's own stdin
    // never ends.
    let metadata = std::fs::metadata(&resolved).map_err(cannot)?;
    if !metadata.is_file() {
        return Err(invalid(
            param,
            format!("{param}: {shown} is not a regular file"),
        ));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(too_big(metadata.len()));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&resolved)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(cannot)?;
    // The file may have grown since the size check.
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(too_big(bytes.len() as u64));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid(param, format!("{param}: {shown} is not UTF-8 text")))?;
    Ok((resolved, text))
}

fn invalid(param: &str, message: String) -> ToolError {
    ToolError::new(Code::InvalidArguments, message).param(param)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Option<JsonObject> {
        serde_json::from_value(value).expect("object")
    }

    #[test]
    fn a_reference_becomes_the_file_text_byte_for_byte() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("req.txt");
        std::fs::write(&path, "GET / HTTP/1.1\r\nHost: a\r\n\r\n").expect("write");
        let mut args = object(json!({"raw_request": {"$file": path}, "host": "a"}));
        let mut notes = Vec::new();
        inline_files(&mut args, &mut notes).expect("inlined");
        let args = args.expect("args");
        assert_eq!(args["raw_request"], "GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(args["host"], "a");
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("read raw_request from "), "{notes:?}");
        assert!(notes[0].ends_with("(27 bytes)"), "{notes:?}");
    }

    #[test]
    fn lines_gives_the_non_empty_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("words.txt");
        std::fs::write(&path, "a\r\n\r\nb\n").expect("write");
        let mut args = object(json!({"payloads": {"$file": path, "lines": true}}));
        inline_files(&mut args, &mut Vec::new()).expect("inlined");
        assert_eq!(args.expect("args")["payloads"], json!(["a", "b"]));
    }

    #[test]
    fn a_missing_file_or_an_extra_key_is_invalid_arguments() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("nope.txt");
        for (args, wanted) in [
            (json!({"spec_json": {"$file": missing}}), "cannot read"),
            (
                json!({"spec_json": {"$file": dir.path()}}),
                "not a regular file",
            ),
            (
                json!({"spec_json": {"$file": "/dev/zero"}}),
                "not a regular file",
            ),
            (
                json!({"spec_json": {"$file": missing, "encoding": "utf-8"}}),
                "takes only",
            ),
        ] {
            let error = inline_files(&mut object(args), &mut Vec::new()).expect_err("refused");
            let value = error.to_value();
            assert_eq!(value["code"], "invalid_arguments", "{value}");
            assert_eq!(value["param"], "spec_json", "{value}");
            assert!(
                value["error"].as_str().is_some_and(|e| e.contains(wanted)),
                "{value}"
            );
        }
    }

    #[test]
    fn other_values_are_left_alone() {
        let original = json!({"x": {"x": 1}, "s": "$file", "n": {"inner": {"$file": "/nope"}}});
        let mut args = object(original.clone());
        let mut notes = Vec::new();
        inline_files(&mut args, &mut notes).expect("untouched");
        assert_eq!(Value::Object(args.expect("args")), original);
        assert_eq!(notes, Vec::<String>::new());
    }
}
