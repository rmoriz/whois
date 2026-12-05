// SPDX-License-Identifier: GPL-2.0-or-later
//! A small gettext implementation over the `.po` catalogs vendored from the
//! upstream package. The catalogs are embedded at build time, so translated
//! output works without installing the `.mo` files.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::CStr;
use std::sync::OnceLock;

include!(concat!(env!("OUT_DIR"), "/catalogs.rs"));

#[derive(Debug)]
struct Entry {
    plural: Option<String>,
    msgstr: Vec<String>,
}

#[derive(Debug, Default)]
struct Catalog {
    entries: HashMap<String, Entry>,
    nplurals: u32,
    plural_expr: String,
}

static CATALOG_MAP: OnceLock<HashMap<String, Catalog>> = OnceLock::new();

fn catalogs() -> &'static HashMap<String, Catalog> {
    CATALOG_MAP.get_or_init(|| {
        let mut map = HashMap::new();
        for (lang, text) in CATALOGS {
            map.insert((*lang).to_string(), parse_po(text));
        }
        map
    })
}

/// Calls `setlocale(LC_ALL, "")`, like the C program at startup.
pub fn set_locale() {
    // SAFETY: setlocale only reads the empty locale name, which is a valid
    // NUL-terminated string, and may update process-global locale state.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
    }
}

/// The character set of the current locale (`nl_langinfo(CODESET)`).
pub fn codeset() -> String {
    // SAFETY: nl_langinfo has no preconditions and returns a static string.
    let ptr = unsafe { libc::nl_langinfo(libc::CODESET) };
    if ptr.is_null() {
        return "UTF-8".to_string();
    }
    // SAFETY: nl_langinfo returned a non-NULL NUL-terminated static string.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// Translates `msgid` using the language selected by the environment.
pub fn gettext(msgid: &str) -> Cow<'_, str> {
    gettext_with_language(language_list().as_deref(), &base_locale(), msgid)
}

/// Translates `msgid` for an explicit language (mainly for tests).
pub fn gettext_for<'a>(lang: &str, msgid: &'a str) -> Cow<'a, str> {
    gettext_with_language(None, lang, msgid)
}

/// gettext lookup with an explicit `LANGUAGE` list and base locale.
pub fn gettext_with_language<'a>(
    language: Option<&str>,
    base: &str,
    msgid: &'a str,
) -> Cow<'a, str> {
    if msgid.is_empty() {
        return Cow::Borrowed(msgid);
    }
    let Some(catalog) = catalog_for(language, base) else {
        return Cow::Borrowed(msgid);
    };
    match catalog.entries.get(msgid).and_then(|e| e.msgstr.first()) {
        Some(s) if !s.is_empty() => Cow::Borrowed(s.as_str()),
        _ => Cow::Borrowed(msgid),
    }
}

/// Translates a singular/plural message using the environment language.
pub fn ngettext<'a>(singular: &'a str, plural: &'a str, n: u64) -> Cow<'a, str> {
    ngettext_with_language(
        language_list().as_deref(),
        &base_locale(),
        singular,
        plural,
        n,
    )
}

/// Translates a singular/plural message for an explicit language.
pub fn ngettext_for<'a>(lang: &str, singular: &'a str, plural: &'a str, n: u64) -> Cow<'a, str> {
    ngettext_with_language(None, lang, singular, plural, n)
}

/// ngettext lookup with an explicit `LANGUAGE` list and base locale.
pub fn ngettext_with_language<'a>(
    language: Option<&str>,
    base: &str,
    singular: &'a str,
    plural: &'a str,
    n: u64,
) -> Cow<'a, str> {
    let english = if n == 1 { singular } else { plural };
    let Some(catalog) = catalog_for(language, base) else {
        return Cow::Borrowed(english);
    };
    let Some(entry) = catalog.entries.get(singular) else {
        return Cow::Borrowed(english);
    };
    if entry.plural.is_none() && entry.msgstr.len() < 2 {
        return match entry.msgstr.first() {
            Some(s) if !s.is_empty() => Cow::Borrowed(s.as_str()),
            _ => Cow::Borrowed(english),
        };
    }
    let idx = plural_index(&catalog.plural_expr, catalog.nplurals, n);
    match entry.msgstr.get(idx) {
        Some(s) if !s.is_empty() => Cow::Borrowed(s.as_str()),
        _ => Cow::Borrowed(english),
    }
}

fn lookup_catalog(lang: &str) -> Option<&'static Catalog> {
    let normalized = normalize_lang(lang);
    if normalized.is_empty() {
        return None;
    }
    let map = catalogs();
    if let Some(c) = map.get(&normalized) {
        return Some(c);
    }
    if let Some((base, _)) = normalized.split_once('_') {
        if let Some(c) = map.get(base) {
            return Some(c);
        }
    }
    None
}

fn base_locale() -> String {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                return value;
            }
        }
    }
    "C".to_string()
}

fn language_list() -> Option<String> {
    std::env::var("LANGUAGE")
        .ok()
        .filter(|value| !value.is_empty())
}

fn catalog_for(language: Option<&str>, base: &str) -> Option<&'static Catalog> {
    // gettext ignores LANGUAGE when the base locale is C/POSIX.
    if is_c_locale(base) {
        return None;
    }
    if let Some(list) = language {
        for part in list.split(':') {
            if part.is_empty() {
                continue;
            }
            if let Some(catalog) = lookup_catalog(part) {
                return Some(catalog);
            }
        }
    }
    lookup_catalog(base)
}

fn normalize_lang(lang: &str) -> String {
    let stripped = lang.split(['.', '@']).next().unwrap_or("");
    stripped.replace('-', "_")
}

fn is_c_locale(lang: &str) -> bool {
    let normalized = normalize_lang(lang);
    normalized.is_empty() || normalized == "C" || normalized == "POSIX"
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LastField {
    None,
    Msgid,
    MsgidPlural,
    Msgstr(usize),
}

fn parse_po(text: &str) -> Catalog {
    let mut catalog = Catalog {
        nplurals: 2,
        ..Default::default()
    };
    let mut entries: Vec<(String, Entry)> = Vec::new();
    let mut current: Option<(String, Entry)> = None;
    let mut pending_fuzzy = false;
    let mut last = LastField::None;

    for raw in text.lines() {
        if raw.starts_with("#~") {
            continue;
        }
        if raw.starts_with("#,") {
            if raw.contains("fuzzy") {
                pending_fuzzy = true;
            }
            continue;
        }
        if raw.starts_with('#') {
            continue;
        }
        let line = raw.trim_start();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = keyword(line, "msgid_plural") {
            if let Some((_, entry)) = current.as_mut() {
                entry.plural = quoted(rest);
            }
            last = LastField::MsgidPlural;
            continue;
        }
        if let Some(rest) = keyword(line, "msgid") {
            if let Some(done) = current.take() {
                entries.push(done);
            }
            current = Some((
                quoted(rest).unwrap_or_default(),
                Entry {
                    plural: None,
                    msgstr: Vec::new(),
                },
            ));
            if pending_fuzzy {
                current = None;
                pending_fuzzy = false;
            }
            last = LastField::Msgid;
            continue;
        }
        if let Some(rest) = keyword(line, "msgstr[") {
            if let Some(field) = set_msgstr_index(&mut current, rest) {
                last = field;
            }
            continue;
        }
        if let Some(rest) = keyword(line, "msgstr") {
            if let Some(field) = set_msgstr(&mut current, rest) {
                last = field;
            }
            continue;
        }
        if line.starts_with('"') {
            if let Some(value) = quoted(line) {
                append_continuation(&mut current, last, &value);
            }
        }
    }
    if let Some(done) = current.take() {
        entries.push(done);
    }

    for (msgid, entry) in entries {
        if msgid.is_empty() {
            if let Some(header) = entry.msgstr.first() {
                if let Some(forms) = header.lines().find_map(|l| l.strip_prefix("Plural-Forms:")) {
                    parse_plural_forms(forms, &mut catalog);
                }
            }
            continue;
        }
        catalog.entries.insert(msgid, entry);
    }
    catalog
}

/// Stores a `msgstr[N]` line and reports the field that continuations extend.
fn set_msgstr_index(current: &mut Option<(String, Entry)>, rest: &str) -> Option<LastField> {
    let (_, entry) = current.as_mut()?;
    let close = rest.find(']')?;
    let idx = rest[..close].trim().parse::<usize>().ok()?;
    if entry.msgstr.len() <= idx {
        entry.msgstr.resize(idx + 1, String::new());
    }
    entry.msgstr[idx] = quoted(&rest[close + 1..]).unwrap_or_default();
    Some(LastField::Msgstr(idx))
}

/// Stores a `msgstr` line and reports the field that continuations extend.
fn set_msgstr(current: &mut Option<(String, Entry)>, rest: &str) -> Option<LastField> {
    let (_, entry) = current.as_mut()?;
    if entry.msgstr.is_empty() {
        entry.msgstr.push(quoted(rest).unwrap_or_default());
    } else {
        entry.msgstr[0] = quoted(rest).unwrap_or_default();
    }
    Some(LastField::Msgstr(0))
}

/// Appends a quoted continuation line to the field it follows.
fn append_continuation(current: &mut Option<(String, Entry)>, last: LastField, value: &str) {
    let Some(cur) = current.as_mut() else {
        return;
    };
    match last {
        LastField::Msgid => cur.0.push_str(value),
        LastField::MsgidPlural => {
            if let Some(plural) = cur.1.plural.as_mut() {
                plural.push_str(value);
            }
        }
        LastField::Msgstr(idx) => {
            if cur.1.msgstr.len() <= idx {
                cur.1.msgstr.resize(idx + 1, String::new());
            }
            cur.1.msgstr[idx].push_str(value);
        }
        LastField::None => {}
    }
}

fn keyword<'a>(line: &'a str, kw: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(kw)?;
    if kw.ends_with('[') {
        return Some(rest);
    }
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest)
    } else {
        None
    }
}

fn quoted(rest: &str) -> Option<String> {
    let rest = rest.trim();
    if !rest.starts_with('"') {
        return None;
    }
    let close = rest.rfind('"')?;
    if close == 0 {
        return None;
    }
    Some(unescape(&rest[1..close]))
}

fn unescape(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'x' => {
                    let mut value = 0u8;
                    let mut consumed = 0;
                    while consumed < 2 && i + 1 < bytes.len() {
                        if let Some(d) = char::from(bytes[i + 1]).to_digit(16) {
                            value = value
                                .wrapping_mul(16)
                                .wrapping_add(u8::try_from(d).expect("hex digit"));
                            i += 1;
                            consumed += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(value);
                }
                b'0'..=b'7' => {
                    let mut value = bytes[i] - b'0';
                    let mut consumed = 1;
                    while consumed < 3 && i + 1 < bytes.len() {
                        if (b'0'..=b'7').contains(&bytes[i + 1]) {
                            value = value.wrapping_mul(8).wrapping_add(bytes[i + 1] - b'0');
                            i += 1;
                            consumed += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(value);
                }
                other => out.push(other),
            }
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_plural_forms(forms: &str, catalog: &mut Catalog) {
    for part in forms.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("nplurals=") {
            if let Ok(n) = value.trim().parse::<u32>() {
                if n > 0 {
                    catalog.nplurals = n;
                }
            }
        } else if let Some(expr) = part.strip_prefix("plural=") {
            catalog.plural_expr = expr.trim().to_string();
        }
    }
}

fn plural_index(expr: &str, nplurals: u32, n: u64) -> usize {
    let last = usize::try_from(nplurals.saturating_sub(1)).expect("plural count fits usize");
    if expr.is_empty() {
        return if n == 1 { 0 } else { 1.min(last) };
    }
    let mut parser = ExprParser {
        bytes: expr.as_bytes(),
        pos: 0,
        failed: false,
    };
    let value = parser.ternary(i64::try_from(n).unwrap_or(i64::MAX));
    parser.skip_ws();
    if parser.failed || parser.pos != parser.bytes.len() || value < 0 {
        return if n == 1 { 0 } else { 1.min(last) };
    }
    usize::try_from(value).unwrap_or(usize::MAX).min(last)
}

struct ExprParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    failed: bool,
}

impl ExprParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn eat(&mut self, token: &[u8]) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(token) {
            self.pos += token.len();
            true
        } else {
            false
        }
    }

    fn ternary(&mut self, n: i64) -> i64 {
        let cond = self.or(n);
        if self.eat(b"?") {
            let yes = self.ternary(n);
            if !self.eat(b":") {
                self.failed = true;
            }
            let no = self.ternary(n);
            if cond != 0 {
                yes
            } else {
                no
            }
        } else {
            cond
        }
    }

    fn or(&mut self, n: i64) -> i64 {
        let mut value = self.and(n);
        while self.eat(b"||") {
            let rhs = self.and(n);
            value = i64::from((value != 0) || (rhs != 0));
        }
        value
    }

    fn and(&mut self, n: i64) -> i64 {
        let mut value = self.equality(n);
        while self.eat(b"&&") {
            let rhs = self.equality(n);
            value = i64::from((value != 0) && (rhs != 0));
        }
        value
    }

    fn equality(&mut self, n: i64) -> i64 {
        let mut value = self.relational(n);
        loop {
            if self.eat(b"==") {
                value = i64::from(value == self.relational(n));
            } else if self.eat(b"!=") {
                value = i64::from(value != self.relational(n));
            } else {
                return value;
            }
        }
    }

    fn relational(&mut self, n: i64) -> i64 {
        let mut value = self.additive(n);
        loop {
            if self.eat(b"<=") {
                value = i64::from(value <= self.additive(n));
            } else if self.eat(b">=") {
                value = i64::from(value >= self.additive(n));
            } else if self.eat(b"<") {
                value = i64::from(value < self.additive(n));
            } else if self.eat(b">") {
                value = i64::from(value > self.additive(n));
            } else {
                return value;
            }
        }
    }

    fn additive(&mut self, n: i64) -> i64 {
        let mut value = self.multiplicative(n);
        loop {
            if self.eat(b"+") {
                value = value.wrapping_add(self.multiplicative(n));
            } else if self.eat(b"-") {
                value = value.wrapping_sub(self.multiplicative(n));
            } else {
                return value;
            }
        }
    }

    fn multiplicative(&mut self, n: i64) -> i64 {
        let mut value = self.unary(n);
        loop {
            if self.eat(b"*") {
                value = value.wrapping_mul(self.unary(n));
            } else if self.eat(b"/") {
                let rhs = self.unary(n);
                if rhs == 0 {
                    self.failed = true;
                    return 0;
                }
                value /= rhs;
            } else if self.eat(b"%") {
                let rhs = self.unary(n);
                if rhs == 0 {
                    self.failed = true;
                    return 0;
                }
                value %= rhs;
            } else {
                return value;
            }
        }
    }

    fn unary(&mut self, n: i64) -> i64 {
        if self.eat(b"!") {
            return i64::from(self.unary(n) == 0);
        }
        if self.eat(b"-") {
            return -self.unary(n);
        }
        self.primary(n)
    }

    fn primary(&mut self, n: i64) -> i64 {
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let value = self.ternary(n);
                if !self.eat(b")") {
                    self.failed = true;
                }
                value
            }
            Some(b'n') => {
                self.pos += 1;
                n
            }
            Some(b) if b.is_ascii_digit() => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                std::str::from_utf8(&self.bytes[start..self.pos])
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or_else(|| {
                        self.failed = true;
                        0
                    })
            }
            _ => {
                self.failed = true;
                0
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::plural_index;

    #[test]
    fn trailing_garbage_uses_the_default_rule() {
        // A catalog can carry a truncated expression like `n == 1 x`;
        // the parser must not select an index from the partial `n == 1`.
        assert_eq!(plural_index("n == 1 x", 2, 1), 0);
        assert_eq!(plural_index("n == 1 x", 2, 2), 1);
    }
}
