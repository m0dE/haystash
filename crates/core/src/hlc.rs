//! The clock: milliseconds since the Unix epoch, natively from the system clock and in
//! WebAssembly from the time source the host installs ([`TIME_SOURCE`]).

pub fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[cfg(target_arch = "wasm32")]
fn js_now() -> u64 {
    // Avoids a js-sys dependency in core: the wasm crate installs the time source.
    TIME_SOURCE.with(|t| t.get().map(|f| f()).unwrap_or(0))
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    pub static TIME_SOURCE: std::cell::OnceCell<fn() -> u64> = const { std::cell::OnceCell::new() };
}
