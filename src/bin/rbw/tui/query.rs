use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};

use super::feed::ListEntry;

fn host(uri: &str) -> String {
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
    for part in e.user.iter().chain(e.folder.iter()) {
        s.push(' ');
        s.push_str(part);
    }
    for uri in &e.uris {
        s.push(' ');
        s.push_str(&host(uri));
    }
    s
}

/// Indices of the entries matching `query` (nucleo syntax: `'exact`,
/// `^prefix`, `suffix$`, `!not`), best score first; an empty query keeps
/// the input order.
pub fn filter(query: &str, entries: &[ListEntry]) -> Vec<usize> {
    if query.trim().is_empty() {
        return (0..entries.len()).collect();
    }
    let pattern =
        Pattern::parse(query, CaseMatching::Smart, Normalization::Smart);
    let mut matcher = Matcher::new(Config::DEFAULT);
    let mut buf = vec![];
    let mut scored: Vec<(u32, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let hay = haystack(e);
            pattern
                .score(Utf32Str::new(&hay, &mut buf), &mut matcher)
                .map(|s| (s, i))
        })
        .collect();
    // stable sort: ties keep input order
    scored.sort_by_key(|a| std::cmp::Reverse(a.0));
    scored.into_iter().map(|(_, i)| i).collect()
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
        }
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
}
