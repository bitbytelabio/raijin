//! Source maps: finding a script's map reference, decoding inline maps, and reading a map's
//! sources and mappings.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sourcemap::{DecodedMap, SourceMap};

use crate::{MapReport, MapSource};

/// Largest map parsed.
const MAX_MAP_BYTES: usize = 16 << 20;

const MARKER: &str = "sourceMappingURL=";

/// The map a script names in its `//# sourceMappingURL=` (or `/*# ... */`) comment.
pub(crate) fn reference(text: &str) -> Option<String> {
    let at = text.rfind(MARKER)?;
    let bytes = text.as_bytes();
    let mut before = at.checked_sub(1)?;
    while before > 0 && (bytes[before] == b' ' || bytes[before] == b'\t') {
        before -= 1;
    }
    if before < 2 || (bytes[before] != b'#' && bytes[before] != b'@') {
        return None;
    }
    let opener = &bytes[before - 2..before];
    if opener != b"//" && opener != b"/*" {
        return None;
    }
    let rest = &text[at + MARKER.len()..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let value = rest[..end].trim_end_matches("*/");
    (!value.is_empty()).then(|| value.to_owned())
}

/// The map a response names: its `SourceMap` (or older `X-SourceMap`) header, else the script's
/// comment.
pub fn source_map_reference(text: &str, headers: &[(String, String)]) -> Option<String> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| {
                v.lines()
                    .next()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
            })
    };
    header("sourcemap")
        .or_else(|| header("x-sourcemap"))
        .or_else(|| reference(text))
}

/// The bytes of a `data:` map reference (base64 or percent-encoded); None for any other reference.
pub fn inline_source_map(reference: &str) -> Option<Vec<u8>> {
    if !reference.get(..5)?.eq_ignore_ascii_case("data:") {
        return None;
    }
    let (meta, payload) = reference.split_once(',')?;
    if payload.len() > MAX_MAP_BYTES * 2 {
        return None;
    }
    if meta.to_ascii_lowercase().contains(";base64") {
        let clean: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
        STANDARD.decode(clean.as_bytes()).ok()
    } else {
        Some(percent_decode(payload))
    }
}

fn percent_decode(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// A v3 source map (index maps flattened, a leading `)]}'` line skipped); None for anything else.
pub fn parse_source_map(bytes: &[u8]) -> Option<MapReport> {
    if bytes.len() > MAX_MAP_BYTES {
        return None;
    }
    let map = match sourcemap::decode_slice(bytes).ok()? {
        DecodedMap::Regular(map) => map,
        DecodedMap::Index(index) => index.flatten().ok()?,
        DecodedMap::Hermes(hermes) => SourceMap::clone(&hermes),
    };
    let sources = (0..map.get_source_count())
        .filter_map(|i| {
            let name = map.get_source(i)?.to_owned();
            Some(MapSource {
                name,
                content: map.get_source_contents(i).map(str::to_owned),
            })
        })
        .collect();
    Some(MapReport { sources, map })
}

#[cfg(test)]
mod tests {
    use super::{inline_source_map, parse_source_map, reference, source_map_reference};

    #[test]
    fn references_come_from_the_comment_or_the_header() {
        assert_eq!(
            reference("x()\n//# sourceMappingURL=app.js.map\n").as_deref(),
            Some("app.js.map")
        );
        assert_eq!(
            reference("x()\n/*# sourceMappingURL=a.map */").as_deref(),
            Some("a.map")
        );
        assert_eq!(reference("var s = 'sourceMappingURL=x'"), None);
        let headers = vec![("SourceMap".to_owned(), "/m.map".to_owned())];
        assert_eq!(
            source_map_reference("//# sourceMappingURL=other.map", &headers).as_deref(),
            Some("/m.map")
        );
    }

    #[test]
    fn inline_maps_decode() {
        assert_eq!(
            inline_source_map("data:application/json;base64,e30=").as_deref(),
            Some(&b"{}"[..])
        );
        assert_eq!(
            inline_source_map("data:application/json,%7B%7D").as_deref(),
            Some(&b"{}"[..])
        );
        assert_eq!(inline_source_map("app.js.map"), None);
    }

    #[test]
    fn sources_and_mappings() {
        let map = br#")]}'
{"version":3,"file":"app.js","sourceRoot":"webpack://","sources":["src/api.ts"],"sourcesContent":["export const a = fetch('/api/x');"],"names":[],"mappings":"AAAA,SAAS"}"#;
        let report = parse_source_map(map).expect("map");
        assert_eq!(report.sources.len(), 1);
        assert_eq!(report.sources[0].name, "webpack://src/api.ts");
        assert!(
            report.sources[0]
                .content
                .as_deref()
                .unwrap_or_default()
                .contains("/api/x")
        );
        assert_eq!(
            report.original(1, 10),
            Some(("webpack://src/api.ts".to_owned(), 1, 10))
        );
        assert!(parse_source_map(b"not a map").is_none());
    }
}
