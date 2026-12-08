use nucleo_matcher::pattern::{
    AtomKind, CaseMatching, Normalization, Pattern,
};
use nucleo_matcher::{Config, Matcher, Utf32Str};

use super::feed::ListEntry;

pub(super) fn host(uri: &str) -> String {
    url::Url::parse(uri)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_start_matches("www.").to_string())
        })
        .unwrap_or_else(|| uri.to_string())
}

fn haystack(e: &ListEntry) -> String {
    let mut s = e.name.clone();
    for part in e.user.iter().chain(&e.folder).chain(&e.field_names) {
        s.push(' ');
        s.push_str(part);
    }
    for uri in &e.uris {
        s.push(' ');
        s.push_str(&host(uri));
    }
    s
}

fn fold(s: &str) -> String {
    nucleo_matcher::chars::graphemes(s)
        .map(|c| {
            nucleo_matcher::chars::to_lower_case(
                nucleo_matcher::chars::normalize(c),
            )
        })
        .collect()
}

/// Indices of the entries matching `query`, in input order. Words are
/// case- and accent-insensitive substrings that must all appear; `!not`,
/// `^prefix` and `suffix$` are supported too.
pub fn filter(query: &str, entries: &[ListEntry]) -> Vec<usize> {
    if query.trim().is_empty() {
        return (0..entries.len()).collect();
    }
    let pattern =
        Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart);
    let atoms: Vec<_> = pattern
        .atoms
        .iter()
        .map(|a| (a, fold(&a.needle_text().to_string())))
        .collect();
    let mut matcher = Matcher::new(Config::DEFAULT);
    let mut buf = vec![];
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let hay = haystack(e);
            let folded = fold(&hay);
            atoms.iter().all(|(atom, needle)| match atom.kind {
                AtomKind::Fuzzy | AtomKind::Substring => {
                    folded.contains(needle.as_str()) != atom.negative
                }
                _ => atom
                    .score(Utf32Str::new(&hay, &mut buf), &mut matcher)
                    .is_some(),
            })
        })
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::feed::Kind;
    use super::*;

    fn entry(name: &str, user: Option<&str>, uris: &[&str]) -> ListEntry {
        ListEntry {
            id: name.to_string(),
            name: name.to_string(),
            user: user.map(str::to_string),
            folder: None,
            uris: uris.iter().map(|u| (*u).to_string()).collect(),
            kind: Kind::Login,
            favorite: false,
            reprompt: false,
            has_totp: false,
            field_names: vec![],
            modified: None,
        }
    }

    #[test]
    fn test_decomposed_accent_matches_plain() {
        let es = [entry("Zu\u{308}rich", None, &[])];
        assert_eq!(filter("zurich", &es), vec![0]);
    }

    #[test]
    fn test_exact_prefix_suffix_not() {
        let es = [
            entry("github work", None, &[]),
            entry("gitlab", None, &[]),
            entry("my github", None, &[]),
        ];
        assert_eq!(filter("'gitlab", &es), vec![1]);
        let mut v = filter("^github", &es);
        v.sort_unstable();
        assert_eq!(v, vec![0]);
        assert_eq!(filter("github$", &es), vec![2]);
        let mut v = filter("git !lab", &es);
        v.sort_unstable();
        assert_eq!(v, vec![0, 2]);
    }

    #[test]
    fn test_empty_query_keeps_order() {
        let es = [entry("b", None, &[]), entry("a", None, &[])];
        assert_eq!(filter("", &es), vec![0, 1]);
        assert_eq!(filter("  ", &es), vec![0, 1]);
    }

    #[test]
    fn test_matches_uri_host() {
        let es = [
            entry("one", None, &["https://www.example.org/login?x=zebra"]),
            entry("two", None, &["not a url zebra"]),
        ];
        assert_eq!(filter("example", &es), vec![0]);
        // the path is not matched, only the host
        assert_eq!(filter("login", &es), Vec::<usize>::new());
        assert_eq!(filter("zebra", &es), vec![1]);
    }

    fn named(name: &str) -> ListEntry {
        entry(name, None, &[])
    }

    #[test]
    fn test_no_fuzzy() {
        let mut e = entry(
            "github.com",
            Some("gd.mail.89@gmail.com"),
            &["https://github.com"],
        );
        e.folder = Some("personal".into());
        assert_eq!(filter("gitlab", &[e]), Vec::<usize>::new());
    }

    #[test]
    fn test_words_and() {
        let es = [
            named("gitlab_personal"),
            named("github lab"),
            named("github"),
        ];
        assert_eq!(filter("git lab", &es), vec![0, 1]);
    }

    #[test]
    fn test_case_insensitive() {
        assert_eq!(filter("GitLab", &[named("gitlab")]), vec![0]);
        assert_eq!(filter("gitlab", &[named("GitLab")]), vec![0]);
    }

    #[test]
    fn test_non_ascii() {
        assert_eq!(filter("gitlab", &[named("Zürich gitlab")]), vec![0]);
        assert_eq!(filter("гит", &[named("мой гит")]), vec![0]);
        assert_eq!(filter("zurich", &[named("Zürich")]), vec![0]);
        assert_eq!(filter("ΟΔΟΣ", &[named("ΟΔΟΣ")]), vec![0]);
    }

    #[test]
    fn test_field_names_searched() {
        let mut e = named("x");
        e.field_names = vec!["ApiKey".into()];
        assert_eq!(filter("apikey", &[e]), vec![0]);
    }

    #[test]
    fn test_suffix_anchor() {
        let mut a = entry("a", None, &["https://example.com"]);
        a.field_names = vec!["zz".into()];
        let mut b = named("b");
        b.field_names = vec!["zz".into()];
        assert_eq!(filter("com$", std::slice::from_ref(&a)), vec![0]);
        assert_eq!(
            filter("zz$", std::slice::from_ref(&a)),
            Vec::<usize>::new()
        );
        assert_eq!(filter("zz$", &[b]), vec![0]);
    }

    #[test]
    fn test_keeps_input_order() {
        let es = [named("a very long gitlab name"), named("gitlab")];
        assert_eq!(filter("gitlab", &es), vec![0, 1]);
    }

    #[test]
    fn test_negated_anchors() {
        let es = [named("github work"), named("gitlab"), named("my github")];
        assert_eq!(filter("!^github", &es), vec![1, 2]);
        assert_eq!(filter("!github$", &es), vec![0, 1]);
    }

    #[test]
    fn test_escaped_space() {
        let es = [named("my github"), named("github my")];
        assert_eq!(filter("my\\ github", &es), vec![0]);
    }
}
