// the password generator popup: options, preview and keys; no I/O
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rbw::pwgen::{generate, Mode, Options, LENGTH, WORDS};
use zeroize::Zeroizing;

use super::app::StatusKind;

#[derive(Debug, PartialEq, Eq)]
pub enum GenAction {
    None,
    Status(StatusKind, String),
    Accept,
    Close,
}

pub struct Generator {
    pub opts: Options,
    pub preview: Zeroizing<String>,
    pub reveal: bool,
    focus: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    Mode,
    Length,
    Upper,
    Lower,
    Digits,
    Symbols,
    Avoid,
    Words,
}

const PASSWORD_ROWS: &[Row] = &[
    Row::Mode,
    Row::Length,
    Row::Upper,
    Row::Lower,
    Row::Digits,
    Row::Symbols,
    Row::Avoid,
];
const PASSPHRASE_ROWS: &[Row] = &[Row::Mode, Row::Words];

fn step(
    v: usize,
    by: isize,
    range: &std::ops::RangeInclusive<usize>,
) -> usize {
    v.saturating_add_signed(by)
        .clamp(*range.start(), *range.end())
}

impl Generator {
    pub fn new(opts: Options) -> Self {
        let opts = opts.normalized();
        Self {
            preview: generate(&opts),
            opts,
            reveal: false,
            focus: 0,
        }
    }

    fn row_list(&self) -> &'static [Row] {
        match self.opts.mode {
            Mode::Password => PASSWORD_ROWS,
            Mode::Passphrase => PASSPHRASE_ROWS,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> GenAction {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let row = self.row_list()[self.focus];
        let mut opts = self.opts;
        match key.code {
            KeyCode::Char('g') if ctrl => {
                self.preview = generate(&self.opts);
                return GenAction::None;
            }
            KeyCode::Char('r') if ctrl => {
                self.reveal = !self.reveal;
                return GenAction::None;
            }
            KeyCode::Enter => return GenAction::Accept,
            KeyCode::Esc => return GenAction::Close,
            KeyCode::Up => self.focus = self.focus.saturating_sub(1),
            KeyCode::Down => {
                self.focus = (self.focus + 1).min(self.row_list().len() - 1);
            }
            KeyCode::PageUp | KeyCode::PageDown
                if opts.mode == Mode::Password =>
            {
                let by = if key.code == KeyCode::PageUp { 10 } else { -10 };
                opts.length = step(opts.length, by, &LENGTH);
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if !ctrl => {
                let by = match key.code {
                    KeyCode::Left => -1,
                    KeyCode::Right => 1,
                    _ => 0,
                };
                match row {
                    Row::Mode => {
                        opts.mode = match (by, opts.mode) {
                            (-1, _) | (0, Mode::Passphrase) => Mode::Password,
                            _ => Mode::Passphrase,
                        };
                    }
                    Row::Length => {
                        opts.length = step(opts.length, by, &LENGTH);
                    }
                    Row::Words => opts.words = step(opts.words, by, &WORDS),
                    Row::Upper => opts.upper = !opts.upper,
                    Row::Lower => opts.lower = !opts.lower,
                    Row::Digits => opts.digits = !opts.digits,
                    Row::Symbols => opts.symbols = !opts.symbols,
                    Row::Avoid => {
                        opts.avoid_ambiguous = !opts.avoid_ambiguous;
                    }
                }
            }
            _ => {}
        }
        if !(opts.upper || opts.lower || opts.digits || opts.symbols) {
            return GenAction::Status(
                StatusKind::Err,
                "at least one character set is required".to_string(),
            );
        }
        if opts != self.opts {
            self.opts = opts;
            self.preview = generate(&self.opts);
        }
        GenAction::None
    }

    /// option rows only: the preview is drawn from `preview`
    /// A click on row `i` focuses it; on the focused row it returns Space,
    /// which toggles a switch or the mode.
    pub fn click(&mut self, i: usize) -> Option<KeyCode> {
        if i >= self.row_list().len() {
            return None;
        }
        let again = i == self.focus;
        self.focus = i;
        again.then_some(KeyCode::Char(' '))
    }

    pub fn rows(&self) -> Vec<(String, String, bool)> {
        let on = |b: bool| if b { "on" } else { "off" }.to_string();
        self.row_list()
            .iter()
            .enumerate()
            .map(|(i, row)| {
                let (label, value) = match row {
                    Row::Mode => (
                        "Mode",
                        match self.opts.mode {
                            Mode::Password => "password".to_string(),
                            Mode::Passphrase => "passphrase".to_string(),
                        },
                    ),
                    Row::Length => ("Length", self.opts.length.to_string()),
                    Row::Upper => ("A-Z", on(self.opts.upper)),
                    Row::Lower => ("a-z", on(self.opts.lower)),
                    Row::Digits => ("0-9", on(self.opts.digits)),
                    Row::Symbols => ("Symbols", on(self.opts.symbols)),
                    Row::Avoid => {
                        ("Avoid ambiguous", on(self.opts.avoid_ambiguous))
                    }
                    Row::Words => ("Words", self.opts.words.to_string()),
                };
                (label.to_string(), value, i == self.focus)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn test_preview_on_open() {
        let g = Generator::new(Options::default());
        assert_eq!(g.preview.chars().count(), 16);
        assert!(!g.reveal);
    }

    #[test]
    fn test_option_change_regenerates() {
        let mut g = Generator::new(Options::default());
        let first = g.preview.clone();
        g.handle_key(key(KeyCode::Down)); // Length
        assert_eq!(g.handle_key(key(KeyCode::Right)), GenAction::None);
        assert_eq!(g.opts.length, 17);
        assert_eq!(g.preview.chars().count(), 17);
        assert_ne!(*g.preview, *first);
        let second = g.preview.clone();
        g.handle_key(ctrl('g'));
        assert_ne!(*g.preview, *second);
        assert_eq!(g.handle_key(ctrl('r')), GenAction::None);
        assert!(g.reveal);
    }

    #[test]
    fn test_length_clamped() {
        let mut g = Generator::new(Options::default());
        for _ in 0..10 {
            g.handle_key(key(KeyCode::PageDown));
        }
        assert_eq!(g.opts.length, 5);
        g.handle_key(key(KeyCode::Down));
        g.handle_key(key(KeyCode::Left));
        assert_eq!(g.opts.length, 5);
        for _ in 0..20 {
            g.handle_key(key(KeyCode::PageUp));
        }
        assert_eq!(g.opts.length, 128);
        g.handle_key(key(KeyCode::Right));
        assert_eq!(g.opts.length, 128);
        assert_eq!(g.preview.chars().count(), 128);
    }

    #[test]
    fn test_last_class_refused() {
        let mut g = Generator::new(Options {
            upper: false,
            lower: false,
            digits: false,
            ..Options::default()
        });
        for _ in 0..5 {
            g.handle_key(key(KeyCode::Down)); // Symbols
        }
        assert_eq!(g.rows()[5].0, "Symbols");
        assert!(g.rows()[5].2);
        let before = g.preview.clone();
        assert_eq!(
            g.handle_key(key(KeyCode::Char(' '))),
            GenAction::Status(
                StatusKind::Err,
                "at least one character set is required".to_string()
            )
        );
        assert!(g.opts.symbols);
        assert_eq!(*g.preview, *before);
        // another class on: now symbols may go off
        g.handle_key(key(KeyCode::Up));
        g.handle_key(key(KeyCode::Char(' ')));
        assert!(g.opts.digits);
        g.handle_key(key(KeyCode::Down));
        assert_eq!(g.handle_key(key(KeyCode::Right)), GenAction::None);
        assert!(!g.opts.symbols);
    }

    #[test]
    fn test_mode_rows() {
        let mut g = Generator::new(Options::default());
        let labels = |g: &Generator| {
            g.rows().into_iter().map(|r| r.0).collect::<Vec<_>>()
        };
        assert_eq!(
            labels(&g),
            [
                "Mode",
                "Length",
                "A-Z",
                "a-z",
                "0-9",
                "Symbols",
                "Avoid ambiguous"
            ]
        );
        g.handle_key(key(KeyCode::Right));
        assert_eq!(g.opts.mode, Mode::Passphrase);
        assert_eq!(labels(&g), ["Mode", "Words"]);
        assert_eq!(g.rows()[0].1, "passphrase");
        assert_eq!(g.preview.split(' ').count(), 5);
        // clamped at the bound
        g.handle_key(key(KeyCode::Down));
        g.handle_key(key(KeyCode::Down));
        assert!(g.rows()[1].2);
        g.handle_key(key(KeyCode::Right));
        assert_eq!(g.preview.split(' ').count(), 6);
        // the password never shows in the rows
        let preview = g.preview.clone();
        assert!(g.rows().iter().all(|r| r.1 != *preview));
    }

    #[test]
    fn test_accept_and_close() {
        let mut g = Generator::new(Options::default());
        assert_eq!(g.handle_key(key(KeyCode::Enter)), GenAction::Accept);
        assert_eq!(g.handle_key(key(KeyCode::Esc)), GenAction::Close);
    }
}
