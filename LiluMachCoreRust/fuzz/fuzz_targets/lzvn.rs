//! cargo +nightly fuzz run lzvn: the LZVN decoder on any input with any destination size must not panic
//! (a panic is a trap in the kext) and must report no more bytes than the destination holds.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let cap = u16::from_le_bytes([data[0], data[1]]) as usize;
    let mut dst = vec![0u8; cap];
    let n = lilu_mach_core::lzvn::decode(&mut dst, &data[2..]);
    assert!(n <= cap);
});
