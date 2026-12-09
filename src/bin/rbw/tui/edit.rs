use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Default)]
pub struct Opts {
    pub multiline: bool,
    pub masked: bool,
    pub home_end: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NotMine,
    Moved,
    Changed,
}

/// `*cursor` clamped to `<= len` and back to a char boundary.
pub fn clamp(buf: &str, cursor: &mut usize) {
    *cursor = (*cursor).min(buf.len());
    while !buf.is_char_boundary(*cursor) {
        *cursor -= 1;
    }
}

/// Insert `c` at `*cursor` and advance it. Grows through a fresh buffer so
/// the old allocation is wiped on drop rather than freed with the secret in it.
pub fn insert(buf: &mut Zeroizing<String>, cursor: &mut usize, c: char) {
    clamp(buf, cursor);
    if buf.len() + c.len_utf8() > buf.capacity() {
        let mut grown = Zeroizing::new(String::with_capacity(
            (buf.capacity() * 2).max(32) + c.len_utf8(),
        ));
        grown.push_str(&buf[..*cursor]);
        grown.push(c);
        grown.push_str(&buf[*cursor..]);
        *buf = grown;
    } else {
        buf.insert(*cursor, c);
    }
    *cursor += c.len_utf8();
}

fn word_left(buf: &str, cur: usize, masked: bool) -> usize {
    if masked {
        let start = line_start(buf, cur);
        return if start == cur {
            cur.saturating_sub(1)
        } else {
            start
        };
    }
    let mut i = cur;
    let mut it = buf[..cur].char_indices().rev().peekable();
    while let Some(&(p, c)) = it.peek() {
        if c.is_alphanumeric() {
            break;
        }
        i = p;
        it.next();
    }
    for (p, c) in it {
        if !c.is_alphanumeric() {
            break;
        }
        i = p;
    }
    i
}

fn word_right(buf: &str, cur: usize, masked: bool) -> usize {
    if masked {
        let end = line_end(buf, cur);
        return if end == cur && cur < buf.len() {
            cur + 1
        } else {
            end
        };
    }
    let mut i = cur;
    let mut it = buf[cur..].char_indices().peekable();
    while let Some(&(p, c)) = it.peek() {
        if c.is_alphanumeric() {
            break;
        }
        i = cur + p + c.len_utf8();
        it.next();
    }
    for (p, c) in it {
        if !c.is_alphanumeric() {
            break;
        }
        i = cur + p + c.len_utf8();
    }
    i
}

fn line_start(buf: &str, cur: usize) -> usize {
    buf[..cur].rfind('\n').map_or(0, |p| p + 1)
}

fn line_end(buf: &str, cur: usize) -> usize {
    buf[cur..].find('\n').map_or(buf.len(), |p| cur + p)
}

fn prev_char(buf: &str, cur: usize) -> usize {
    buf[..cur].char_indices().next_back().map_or(0, |(p, _)| p)
}

fn next_char(buf: &str, cur: usize) -> usize {
    cur + buf[cur..].chars().next().map_or(0, char::len_utf8)
}

fn remove(
    buf: &mut Zeroizing<String>,
    cursor: &mut usize,
    a: usize,
    b: usize,
) {
    buf.replace_range(a..b, "");
    *cursor = a;
}

/// The key map from the spec. `Moved` also covers consumed keys that
/// changed nothing (no-op deletes, a dropped newline).
pub fn apply(
    buf: &mut Zeroizing<String>,
    cursor: &mut usize,
    key: KeyEvent,
    opts: Opts,
) -> Outcome {
    clamp(buf, cursor);
    let mods = key.modifiers - KeyModifiers::SHIFT;
    let ctrl = mods.contains(KeyModifiers::CONTROL);
    let alt = mods.contains(KeyModifiers::ALT);
    if ctrl && alt {
        return Outcome::NotMine;
    }
    let word = ctrl || alt;
    let cur = *cursor;
    let m = opts.masked;

    // Ok(target) moves the cursor, Err((a, b)) deletes a..b
    let act: Result<usize, (usize, usize)> = match key.code {
        KeyCode::Char(c) if !word => {
            return match c {
                '\n' | '\r' if !opts.multiline => Outcome::Moved,
                '\r' => {
                    insert(buf, cursor, '\n');
                    Outcome::Changed
                }
                _ => {
                    insert(buf, cursor, c);
                    Outcome::Changed
                }
            };
        }
        KeyCode::Left if word => Ok(word_left(buf, cur, m)),
        KeyCode::Left => Ok(prev_char(buf, cur)),
        KeyCode::Right if word => Ok(word_right(buf, cur, m)),
        KeyCode::Right => Ok(next_char(buf, cur)),
        KeyCode::Home if opts.home_end => Ok(line_start(buf, cur)),
        KeyCode::End if opts.home_end => Ok(line_end(buf, cur)),
        KeyCode::Backspace if word => Err((word_left(buf, cur, m), cur)),
        KeyCode::Backspace => Err((prev_char(buf, cur), cur)),
        KeyCode::Delete if word => Err((cur, word_right(buf, cur, m))),
        KeyCode::Delete => Err((cur, next_char(buf, cur))),
        KeyCode::Char(c) => match (ctrl, c.to_ascii_lowercase()) {
            (true, 'a') => Ok(line_start(buf, cur)),
            (true, 'e') => Ok(line_end(buf, cur)),
            (false, 'b') => Ok(word_left(buf, cur, m)),
            (false, 'f') => Ok(word_right(buf, cur, m)),
            (true, 'h' | 'w') => Err((word_left(buf, cur, m), cur)),
            (false, 'd') => Err((cur, word_right(buf, cur, m))),
            (true, 'u') => Err((line_start(buf, cur), cur)),
            (true, 'k') => Err((cur, line_end(buf, cur))),
            _ => return Outcome::NotMine,
        },
        _ => return Outcome::NotMine,
    };
    match act {
        Ok(to) => {
            *cursor = to;
            Outcome::Moved
        }
        Err((a, b)) if a == b => Outcome::Moved,
        Err((a, b)) => {
            remove(buf, cursor, a, b);
            Outcome::Changed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_masked_word_moves_by_line() {
        let b = "aa\nbb\ncc";
        assert_eq!(word_left(b, 8, true), 6);
        assert_eq!(word_left(b, 6, true), 5);
        assert_eq!(word_right(b, 0, true), 2);
        assert_eq!(word_right(b, 2, true), 3);
        assert_eq!(word_left("secret", 6, true), 0);
        assert_eq!(word_right("secret", 0, true), 6);
    }

    fn k(code: KeyCode, m: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, m)
    }
    const N: KeyModifiers = KeyModifiers::NONE;
    const ALT: KeyModifiers = KeyModifiers::ALT;
    const CTL: KeyModifiers = KeyModifiers::CONTROL;

    fn ed(
        s: &str,
        cur: usize,
        key: KeyEvent,
        opts: Opts,
    ) -> (String, usize, Outcome) {
        let mut b = Zeroizing::new(s.to_string());
        let mut c = cur;
        let o = apply(&mut b, &mut c, key, opts);
        (b.to_string(), c, o)
    }
    fn d(s: &str, cur: usize, key: KeyEvent) -> (String, usize, Outcome) {
        ed(s, cur, key, Opts::default())
    }
    fn ml() -> Opts {
        Opts {
            multiline: true,
            ..Opts::default()
        }
    }

    #[test]
    fn plain_mid_text() {
        let r = d("abc", 1, k(KeyCode::Backspace, N));
        assert_eq!((r.0.as_str(), r.1), ("bc", 0));
        let r = d("abc", 1, k(KeyCode::Delete, N));
        assert_eq!((r.0.as_str(), r.1), ("ac", 1));
        assert_eq!(d("abc", 1, k(KeyCode::Right, N)).1, 2);
    }

    #[test]
    fn insert_middle() {
        let r = d("ac", 1, k(KeyCode::Char('b'), N));
        assert_eq!((r.0.as_str(), r.1, r.2), ("abc", 2, Outcome::Changed));
    }

    #[test]
    fn insert_grows_fresh_buffer() {
        let mut b = Zeroizing::new(String::with_capacity(4));
        b.push_str("abcd");
        let cap = b.capacity();
        assert_eq!(b.len(), cap);
        let mut c = 0;
        insert(&mut b, &mut c, 'x');
        assert_eq!((b.as_str(), c), ("xabcd", 1));
        assert!(b.capacity() > cap);
    }

    #[test]
    fn char_moves_and_deletes() {
        let r = d("ab", 0, k(KeyCode::Left, N));
        assert_eq!((r.1, r.2), (0, Outcome::Moved));
        let r = d("ab", 2, k(KeyCode::Right, N));
        assert_eq!((r.1, r.2), (2, Outcome::Moved));
        let r = d("ab", 0, k(KeyCode::Backspace, N));
        assert_eq!((r.0.as_str(), r.2), ("ab", Outcome::Moved));
        let r = d("ab", 2, k(KeyCode::Delete, N));
        assert_eq!((r.0.as_str(), r.2), ("ab", Outcome::Moved));
    }

    #[test]
    fn word_back_punctuation() {
        let s = "user@example.com";
        for key in [
            k(KeyCode::Backspace, ALT),
            k(KeyCode::Backspace, CTL),
            k(KeyCode::Char('w'), CTL),
            k(KeyCode::Char('h'), CTL),
        ] {
            let r = d(s, s.len(), key);
            assert_eq!(r.0, "user@example.");
            let r = d(&r.0, r.1, key);
            assert_eq!(r.0, "user@");
        }
    }

    #[test]
    fn word_moves() {
        let s = "foo bar.baz";
        assert_eq!(d(s, 11, k(KeyCode::Left, ALT)).1, 8);
        assert_eq!(d(s, 8, k(KeyCode::Char('b'), ALT)).1, 4);
        assert_eq!(d(s, 4, k(KeyCode::Left, CTL)).1, 0);
        assert_eq!(d(s, 0, k(KeyCode::Char('F'), ALT)).1, 3);
        assert_eq!(d(s, 0, k(KeyCode::Char('f'), ALT)).1, 3);
        assert_eq!(d(s, 3, k(KeyCode::Right, CTL)).1, 7);
    }

    #[test]
    fn word_forward_delete() {
        for key in [
            k(KeyCode::Char('d'), ALT),
            k(KeyCode::Delete, CTL),
            k(KeyCode::Delete, ALT),
        ] {
            let r = d("foo bar", 0, key);
            assert_eq!((r.0.as_str(), r.1), (" bar", 0));
        }
    }

    #[test]
    fn line_keys_multiline() {
        let s = "ab\ncd\nef";
        assert_eq!(ed(s, 4, k(KeyCode::Char('a'), CTL), ml()).1, 3);
        assert_eq!(ed(s, 4, k(KeyCode::Char('e'), CTL), ml()).1, 5);
        let r = ed(s, 4, k(KeyCode::Char('u'), CTL), ml());
        assert_eq!((r.0.as_str(), r.1), ("ab\nd\nef", 3));
        let r = ed(s, 4, k(KeyCode::Char('k'), CTL), ml());
        assert_eq!((r.0.as_str(), r.1), ("ab\nc\nef", 4));
    }

    #[test]
    fn home_end_gated() {
        assert_eq!(d("ab", 1, k(KeyCode::Home, N)).2, Outcome::NotMine);
        let o = Opts {
            home_end: true,
            ..Opts::default()
        };
        assert_eq!(ed("ab", 1, k(KeyCode::Home, N), o).1, 0);
        assert_eq!(ed("ab", 1, k(KeyCode::End, N), o).1, 2);
    }

    #[test]
    fn masked_one_word() {
        let o = Opts {
            masked: true,
            ..Opts::default()
        };
        assert_eq!(ed("ab.cd", 5, k(KeyCode::Left, ALT), o).1, 0);
        let r = ed("ab.cd", 5, k(KeyCode::Backspace, ALT), o);
        assert_eq!(r.0, "");
    }

    #[test]
    fn newline_filter() {
        let r = d("ab", 1, k(KeyCode::Char('\n'), N));
        assert_eq!((r.0.as_str(), r.1, r.2), ("ab", 1, Outcome::Moved));
        let r = ed("ab", 1, k(KeyCode::Char('\r'), N), ml());
        assert_eq!((r.0.as_str(), r.1, r.2), ("a\nb", 2, Outcome::Changed));
    }

    #[test]
    fn modifier_rule() {
        let ca = KeyModifiers::CONTROL | KeyModifiers::ALT;
        assert_eq!(d("ab", 1, k(KeyCode::Char('h'), ca)).2, Outcome::NotMine);
        assert_eq!(
            d("ab", 1, k(KeyCode::Left, KeyModifiers::SHIFT)),
            d("ab", 1, k(KeyCode::Left, N))
        );
        assert_eq!(
            d("ab", 1, k(KeyCode::Char('x'), ALT)).2,
            Outcome::NotMine
        );
        assert_eq!(
            d("ab", 1, k(KeyCode::Char('s'), CTL)).2,
            Outcome::NotMine
        );
    }

    #[test]
    fn multibyte_ops() {
        let s = "é日本😀";
        let mut c = s.len();
        let mut seen = vec![];
        for _ in 0..4 {
            let r = d(s, c, k(KeyCode::Left, N));
            c = r.1;
            assert!(s.is_char_boundary(c));
            seen.push(c);
        }
        assert_eq!(seen, [8, 5, 2, 0]);
        let r = d(s, s.len(), k(KeyCode::Backspace, N));
        assert_eq!(r.0, "é日本");
        let mut c = 1;
        clamp("é", &mut c);
        assert_eq!(c, 0);
        let mut c = 99;
        clamp("é", &mut c);
        assert_eq!(c, 2);
    }
}
