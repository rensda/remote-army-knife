//! macOS: operating-system calls through libc.

/// Local wall-clock time from `localtime_r`, so the user's time zone and DST apply.
pub fn local_time() -> crate::terminal_log::LocalTime {
    // SAFETY: time(NULL) only returns the current time; localtime_r writes into `tm`,
    // which is zeroed and lives for the whole call.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return crate::terminal_log::LocalTime { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 };
        }
        tm
    };
    crate::terminal_log::LocalTime {
        year: (tm.tm_year + 1900) as u16,
        month: (tm.tm_mon + 1) as u8,
        day: tm.tm_mday as u8,
        hour: tm.tm_hour as u8,
        minute: tm.tm_min as u8,
        second: tm.tm_sec as u8,
    }
}
