#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    remote_manager_lib::fuzz::scp_listing(data);
});
