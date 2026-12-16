//! All interaction with the person at the keyboard. Passwords are only ever
//! read through this trait, never from arguments or the environment.

use zeroize::Zeroizing;

pub trait Prompt {
    /// Reads a password. A terminal read error is an error, never an empty password.
    fn password(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>>;
    fn confirm(&mut self, question: &str) -> bool;
}

/// Real terminal: hidden password input via `rpassword`, answers from stdin.
pub struct TerminalPrompt;

impl Prompt for TerminalPrompt {
    fn password(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        use anyhow::Context as _;
        rpassword::prompt_password(format!("{label}: "))
            .map(Zeroizing::new)
            .context("cannot read the password from the terminal")
    }

    fn confirm(&mut self, question: &str) -> bool {
        use std::io::Write as _;
        print!("{question} ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return false;
        }
        is_yes(&line)
    }
}

pub fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_lowercase().as_str(), "ja")
}

/// Scripted prompt for tests.
#[cfg(test)]
pub struct Scripted {
    pub passwords: std::collections::VecDeque<String>,
    pub answer: bool,
    /// Answers used one by one before `answer`.
    pub answers: Vec<bool>,
    pub questions: Vec<String>,
    /// Makes `password` fail like a terminal read error.
    pub password_error: bool,
}

#[cfg(test)]
impl Scripted {
    pub fn new(passwords: &[&str], answer: bool) -> Self {
        Self {
            passwords: passwords.iter().map(|s| s.to_string()).collect(),
            answer,
            answers: Vec::new(),
            questions: Vec::new(),
            password_error: false,
        }
    }
}

#[cfg(test)]
impl Prompt for Scripted {
    fn password(&mut self, _label: &str) -> anyhow::Result<Zeroizing<String>> {
        if self.password_error {
            anyhow::bail!("simulated terminal read error");
        }
        Ok(Zeroizing::new(
            self.passwords.pop_front().unwrap_or_default(),
        ))
    }
    fn confirm(&mut self, question: &str) -> bool {
        self.questions.push(question.to_string());
        if self.answers.is_empty() {
            self.answer
        } else {
            self.answers.remove(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_yes;

    #[test]
    fn only_explicit_yes_counts() {
        for y in [
            "ja", " JA
", "Ja",
        ] {
            assert!(is_yes(y), "{y}");
        }
        for n in ["", "nein", "n", "jaa", "ok", "y", "yes", "j", "Y"] {
            assert!(!is_yes(n), "{n}");
        }
    }
}
