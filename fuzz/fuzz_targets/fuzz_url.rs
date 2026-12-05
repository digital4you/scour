#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    scour::url::fuzz_url(data);
    scour::url::extract::fuzz_extract(data);
    scour::url::phish::fuzz_phish(data);
    scour::update::fuzz_url_feed(data);
});
