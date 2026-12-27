use std::env;

use ratatui::style::{Color, Modifier, Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    Color,
    None,
}

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub mode: ColorMode,
}

impl Theme {
    pub fn detect() -> Self {
        let none = env::var_os("NO_COLOR").is_some()
            || env::var("VAULTE_NO_COLOR").ok().as_deref() == Some("1")
            || env::var("TERM").ok().as_deref() == Some("dumb");
        Self {
            mode: if none {
                ColorMode::None
            } else {
                ColorMode::Color
            },
        }
    }

    pub fn plain() -> Self {
        Self {
            mode: ColorMode::None,
        }
    }

    pub fn title(self) -> Style {
        match self.mode {
            ColorMode::Color => Style::default()
                .fg(Color::Rgb(184, 134, 11))
                .add_modifier(Modifier::BOLD),
            ColorMode::None => Style::default().add_modifier(Modifier::BOLD),
        }
    }

    pub fn body(self) -> Style {
        Style::default()
    }

    pub fn gold(self) -> Style {
        match self.mode {
            ColorMode::Color => Style::default().fg(Color::Rgb(184, 134, 11)),
            ColorMode::None => Style::default(),
        }
    }

    pub fn block(self) -> Style {
        match self.mode {
            ColorMode::Color => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ColorMode::None => Style::default().add_modifier(Modifier::BOLD),
        }
    }

    pub fn border(self) -> Style {
        self.gold()
    }

    pub fn hint(self) -> Style {
        match self.mode {
            ColorMode::Color => Style::default().fg(Color::Rgb(184, 134, 11)),
            ColorMode::None => Style::default().add_modifier(Modifier::DIM),
        }
    }

    pub fn grey(self) -> Style {
        match self.mode {
            ColorMode::Color => Style::default().fg(Color::Rgb(128, 128, 128)),
            ColorMode::None => Style::default().add_modifier(Modifier::DIM),
        }
    }
}
