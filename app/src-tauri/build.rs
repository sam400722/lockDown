fn main() {
    // Windows: the DLLs the exe names (dwmapi.dll, wtsapi32.dll, crypt32.dll and others) are loaded by Windows
    // before any of lockDown's code runs, and by default it looks in the exe's own folder first. A DLL with one of
    // those names planted next to lockDown.exe (in Downloads, say, or a per-user install folder) would run inside
    // lockDown before its protections start. This linker flag (LOAD_LIBRARY_SEARCH_SYSTEM32, honoured by Windows 10
    // 1607 and later) makes Windows take them from System32 only.
    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if windows && msvc {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    tauri_build::build()
}
