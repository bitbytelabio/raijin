//! A cheap lexical pre-check: oxc parses, and every AST walk recurses, once per nesting level and
//! once per operand of an operator chain, so a hostile script of a few MB (`[[[[...` or
//! `a+a+a+...`) would overflow the stack. Scripts past these bounds go to the regex fallback.

/// Bracket nesting past which a script is not parsed.
const MAX_NESTING: usize = 500;

/// Binary operators in one comma-, semicolon- and brace-free run past which a script is not parsed.
const MAX_CHAIN: usize = 2000;

/// Whether `text` nests brackets or chains operators deeper than the parser should be given.
/// Strings, template literals, comments and (heuristically) regex literals are skipped.
pub(crate) fn too_deep(text: &str) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut chain = 0usize;
    // Whether a `/` here would start a regex literal (no operand just before it).
    let mut regex_ok = true;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' | b'\'' => {
                i = skip_quoted(b, i + 1, c);
                regex_ok = false;
                continue;
            }
            b'`' => {
                // Template literals hold code in `${...}`: their brackets count, conservatively.
                let (end, nested) = skip_template(b, i + 1);
                if depth + nested > MAX_NESTING {
                    return true;
                }
                i = end;
                regex_ok = false;
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = memchr::memchr(b'\n', &b[i..]).map_or(b.len(), |n| i + n);
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = memchr::memmem::find(&b[i + 2..], b"*/").map_or(b.len(), |n| i + 2 + n + 2);
                continue;
            }
            b'/' if regex_ok => {
                i = skip_regex(b, i + 1);
                regex_ok = false;
                continue;
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return true;
                }
                if c == b'{' {
                    chain = 0;
                }
                regex_ok = true;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if c == b'}' {
                    chain = 0;
                }
                regex_ok = c == b'}';
            }
            b';' | b',' => {
                chain = 0;
                regex_ok = true;
            }
            b'+' | b'-' | b'*' | b'/' | b'%' | b'|' | b'&' | b'^' | b'?' | b'<' | b'>' => {
                chain += 1;
                if chain > MAX_CHAIN {
                    return true;
                }
                regex_ok = true;
            }
            b'=' | b'!' | b':' | b'~' => regex_ok = true,
            c if c.is_ascii_whitespace() => {}
            _ => regex_ok = false,
        }
        i += 1;
    }
    false
}

/// Index after the closing `quote` of a string starting at `i` (escapes honoured).
fn skip_quoted(b: &[u8], mut i: usize, quote: u8) -> usize {
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == quote => return i + 1,
            b'\n' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

/// Index after a template literal starting at `i`, and the deepest bracket nesting inside it.
fn skip_template(b: &[u8], mut i: usize) -> (usize, usize) {
    let mut depth = 0usize;
    let mut max = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'`' if depth == 0 => return (i + 1, max),
            b'(' | b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
                i += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    (b.len(), max)
}

/// Index after the closing `/` (and flags) of a regex literal body starting at `i`.
fn skip_regex(b: &[u8], mut i: usize) -> usize {
    let mut class = false;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'[' => {
                class = true;
                i += 1;
            }
            b']' => {
                class = false;
                i += 1;
            }
            b'/' if !class => return i + 1,
            b'\n' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

#[cfg(test)]
mod tests {
    use super::too_deep;

    #[test]
    fn deep_nesting_and_long_chains_are_refused() {
        assert!(too_deep(&"[".repeat(600)));
        assert!(too_deep(&"a+".repeat(2500)));
        assert!(too_deep(&format!("`${{{}}}`", "[".repeat(600))));
        assert!(!too_deep(&"f(a+b, [c], {d: e});\n".repeat(5000)));
    }

    #[test]
    fn strings_comments_and_regexes_do_not_count() {
        let base64 = "AB+/".repeat(10_000);
        assert!(!too_deep(&format!(
            "const img = \"data:image/png;base64,{base64}\";"
        )));
        assert!(!too_deep(&format!(
            "x();\n//# sourceMappingURL=data:application/json;base64,{base64}\n"
        )));
        assert!(!too_deep(&format!(
            "/* {} */ y = /[(]+/g;",
            "(".repeat(1000)
        )));
    }
}
