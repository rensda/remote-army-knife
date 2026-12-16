// Prevents an additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Production code handles errors; tests may unwrap. An `expect` carries the reason it cannot fail.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

fn main() {
    remote_manager_lib::run()
}
