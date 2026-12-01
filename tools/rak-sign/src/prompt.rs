//! All interaction with the person at the keyboard. Passwords are only ever
//! read through this trait, never from arguments or the environment.

pub trait Prompt {
    fn password(&mut self, label: &str) -> String;
    fn confirm(&mut self, question: &str) -> bool;
}

/// Real terminal: hidden password input via `rpassword`, answers from stdin.
pub struct TerminalPrompt;

impl Prompt for TerminalPrompt {
    fn password(&mut self, label: &str) -> String {
        rpassword::prompt_password(format!("{label}: ")).unwrap_or_default()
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
    matches!(
        answer.trim().to_lowercase().as_str(),
        "ja" | "j" | "yes" | "y"
    )
}

/// Scripted prompt for tests.
#[cfg(test)]
pub struct Scripted {
    pub passwords: std::collections::VecDeque<String>,
    pub answer: bool,
    pub questions: Vec<String>,
}

#[cfg(test)]
impl Scripted {
    pub fn new(passwords: &[&str], answer: bool) -> Self {
        Self {
            passwords: passwords.iter().map(|s| s.to_string()).collect(),
            answer,
            questions: Vec::new(),
        }
    }
}

#[cfg(test)]
impl Prompt for Scripted {
    fn password(&mut self, _label: &str) -> String {
        self.passwords.pop_front().unwrap_or_default()
    }
    fn confirm(&mut self, question: &str) -> bool {
        self.questions.push(question.to_string());
        self.answer
    }
}

#[cfg(test)]
mod tests {
    use super::is_yes;

    #[test]
    fn only_explicit_yes_counts() {
        for y in ["ja", " JA\n", "j", "yes", "Y"] {
            assert!(is_yes(y), "{y}");
        }
        for n in ["", "nein", "n", "jaa", "ok"] {
            assert!(!is_yes(n), "{n}");
        }
    }
}
