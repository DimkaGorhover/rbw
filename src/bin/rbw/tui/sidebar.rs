use super::feed::{Kind, ListEntry};

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum View {
    All,
    Favorites,
    Kind(Kind),
    /// `None`: the entries without a folder
    Folder(Option<String>),
}

const KINDS: [(Kind, &str); 5] = [
    (Kind::Login, "Login"),
    (Kind::Card, "Card"),
    (Kind::Identity, "Identity"),
    (Kind::Note, "Secure note"),
    (Kind::SshKey, "SSH key"),
];

pub fn in_view(view: &View, e: &ListEntry) -> bool {
    match view {
        View::All => true,
        View::Favorites => e.favorite,
        View::Kind(k) => e.kind == *k,
        View::Folder(f) => e.folder == *f,
    }
}

/// The sidebar rows as (view, label, count): all, favorites, kinds, then
/// folders by name with "No folder" last. Empty kinds and an empty
/// Favorites are omitted.
pub fn views(entries: &[ListEntry]) -> Vec<(View, String, usize)> {
    let count = |v: &View| entries.iter().filter(|e| in_view(v, e)).count();
    let mut out = vec![(View::All, "All items".to_string(), entries.len())];
    let mut push = |v: View, label: String, skip_empty: bool| {
        let n = count(&v);
        if n > 0 || !skip_empty {
            out.push((v, label, n));
        }
    };
    push(View::Favorites, "Favorites".to_string(), true);
    for (k, label) in KINDS {
        push(View::Kind(k), label.to_string(), true);
    }
    let mut folders: Vec<&String> =
        entries.iter().filter_map(|e| e.folder.as_ref()).collect();
    folders.sort();
    folders.dedup();
    for f in folders {
        push(View::Folder(Some(f.clone())), f.clone(), true);
    }
    push(View::Folder(None), "No folder".to_string(), true);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: Kind, folder: Option<&str>, favorite: bool) -> ListEntry {
        ListEntry {
            id: String::new(),
            name: String::new(),
            user: None,
            folder: folder.map(str::to_string),
            uris: vec![],
            kind,
            favorite,
            reprompt: false,
            has_totp: false,
            field_names: vec![],
            modified: None,
        }
    }

    #[test]
    fn test_views_counts() {
        let es = [
            entry(Kind::Login, Some("work"), true),
            entry(Kind::Login, Some("home"), false),
            entry(Kind::Note, Some("work"), false),
        ];
        let got: Vec<(String, usize)> =
            views(&es).into_iter().map(|(_, l, n)| (l, n)).collect();
        let want = [
            ("All items", 3),
            ("Favorites", 1),
            ("Login", 2),
            ("Secure note", 1),
            ("home", 1),
            ("work", 2),
        ];
        assert_eq!(got, want.map(|(l, n)| (l.to_string(), n)).to_vec());
        // no favorites: the row is omitted
        let es = [entry(Kind::Card, Some("a"), false)];
        assert!(!views(&es).iter().any(|(v, _, _)| *v == View::Favorites));
    }

    #[test]
    fn test_no_folder_view() {
        let es = [
            entry(Kind::Login, None, false),
            entry(Kind::Login, Some("a"), false),
        ];
        let v = views(&es);
        let last = v.last().unwrap();
        assert_eq!(*last, (View::Folder(None), "No folder".to_string(), 1));
        assert!(in_view(&View::Folder(None), &es[0]));
        assert!(!in_view(&View::Folder(None), &es[1]));
    }
}
