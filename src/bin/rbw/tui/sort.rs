use super::feed::ListEntry;

/// Sorts `entries` for `mode`; ties fall back to name, user, then id, so
/// the order is total.
pub fn sort(
    entries: &mut [ListEntry],
    mode: rbw::config::TuiSort,
    usage: &rbw::usage::Usage,
) {
    use rbw::config::TuiSort;
    // score reads the clock, so each entry's key is computed once to keep
    // the comparisons consistent
    let keys: Vec<_> = entries
        .iter()
        .map(|e| {
            let score = if mode == TuiSort::Usage {
                usage.score(&e.id)
            } else {
                0.0
            };
            let modified = e.modified.filter(|_| mode == TuiSort::Modified);
            let name = (
                e.name.to_lowercase(),
                e.user.as_deref().map(str::to_lowercase),
                e.id.clone(),
            );
            (score, modified, name)
        })
        .collect();
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&a, &b| {
        let (a, b) = (&keys[a], &keys[b]);
        // highest score and newest date first; None sorts after any date
        b.0.total_cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut sorted: Vec<_> =
        order.iter().map(|&i| entries[i].clone()).collect();
    entries.swap_with_slice(&mut sorted);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw::config::TuiSort;

    fn entry(id: &str, name: &str, user: Option<&str>) -> ListEntry {
        ListEntry {
            user: user.map(str::to_string),
            ..super::super::app::test_support::login(id, name)
        }
    }

    fn ids(entries: &[ListEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.id.as_str()).collect()
    }

    #[test]
    fn name_mode() {
        let mut list = vec![
            entry("1", "beta", None),
            entry("2", "Alpha", Some("b")),
            entry("3", "alpha", None),
            entry("5", "<undecryptable>", None),
            entry("4", "same", Some("u")),
            entry("0", "Same", Some("U")),
        ];
        sort(&mut list, TuiSort::Name, &rbw::usage::Usage::default());
        assert_eq!(ids(&list), ["5", "3", "2", "1", "0", "4"]);
    }

    #[test]
    fn usage_mode() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let usage: rbw::usage::Usage = serde_json::from_str(&format!(
            r#"{{"entries":{{"c":[3.0,{now}],"b":[1.0,{now}]}}}}"#
        ))
        .unwrap();
        let mut list = vec![
            entry("a", "zeta", None),
            entry("b", "beta", None),
            entry("c", "gamma", None),
            entry("d", "alpha", None),
        ];
        sort(&mut list, TuiSort::Usage, &usage);
        let names: Vec<_> = list.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["gamma", "beta", "alpha", "zeta"]);
    }

    #[test]
    fn modified_mode() {
        let at = |secs| {
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
        };
        let mut list = vec![
            entry("b", "b", None),
            ListEntry {
                modified: at(1),
                ..entry("t1", "z1", None)
            },
            entry("a", "a", None),
            ListEntry {
                modified: at(2),
                ..entry("t2", "z2", None)
            },
        ];
        sort(&mut list, TuiSort::Modified, &rbw::usage::Usage::default());
        assert_eq!(ids(&list), ["t2", "t1", "a", "b"]);
    }

    #[test]
    fn stable_across_cycles() {
        let usage = rbw::usage::Usage::default();
        let mut list = vec![
            entry("a", "same", None),
            entry("b", "Same", None),
            entry("c", "x", Some("u")),
            entry("d", "x", Some("u")),
        ];
        sort(&mut list, TuiSort::Name, &usage);
        let first: Vec<_> =
            ids(&list).into_iter().map(String::from).collect();
        for mode in [TuiSort::Usage, TuiSort::Modified, TuiSort::Name] {
            sort(&mut list, mode, &usage);
        }
        assert_eq!(ids(&list), first);
    }
}
