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
    // one pass over the entries for every count
    let mut favorites = 0;
    let mut kinds = [0; KINDS.len()];
    let mut folders: std::collections::BTreeMap<&String, usize> =
        std::collections::BTreeMap::new();
    let mut no_folder = 0;
    for e in entries {
        favorites += usize::from(e.favorite);
        if let Some(i) = KINDS.iter().position(|(k, _)| *k == e.kind) {
            kinds[i] += 1;
        }
        match &e.folder {
            Some(f) => *folders.entry(f).or_default() += 1,
            None => no_folder += 1,
        }
    }
    let mut out = vec![(View::All, "All items".to_string(), entries.len())];
    let mut push = |v: View, label: String, n: usize| {
        if n > 0 {
            out.push((v, label, n));
        }
    };
    push(View::Favorites, "Favorites".to_string(), favorites);
    for ((k, label), n) in KINDS.into_iter().zip(kinds) {
        push(View::Kind(k), label.to_string(), n);
    }
    for (f, n) in folders {
        push(View::Folder(Some(f.clone())), f.clone(), n);
    }
    push(View::Folder(None), "No folder".to_string(), no_folder);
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
