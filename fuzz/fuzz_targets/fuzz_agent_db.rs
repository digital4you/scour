#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    scour::fuzzing::fuzz_agent_and_db(data);
});
