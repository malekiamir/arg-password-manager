//! Texts in this user's part of the Windows registry, where browsers look for Arg's helper. Each is
//! the unnamed value of a key of its own.

use std::io;

use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyW, RegGetValueW, RegSetKeyValueW,
};
use windows::core::{HSTRING, PCWSTR};

fn check(result: WIN32_ERROR) -> io::Result<()> {
    match result.0 {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// Reads the text. `NotFound` if there is none.
pub fn read(key: &str) -> io::Result<String> {
    // Longer than the path of any file that Arg writes.
    let mut text = [0u16; 4096];
    let mut size = size_of_val(&text) as u32;
    // SAFETY: `text` is valid for writes of `size` bytes, and the key's name ends with a zero.
    check(unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            &HSTRING::from(key),
            PCWSTR::null(),
            RRF_RT_REG_SZ,
            None,
            Some(text.as_mut_ptr().cast()),
            Some(&raw mut size),
        )
    })?;
    // It always ends with a zero.
    let text = text.split(|c| *c == 0).next().unwrap_or_default();
    Ok(String::from_utf16_lossy(text))
}

/// Writes the text, and makes the key if it is not there.
pub fn write(key: &str, text: &str) -> io::Result<()> {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: `text` is valid for reads of its size and ends with a zero, as does the key's name.
    check(unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            &HSTRING::from(key),
            PCWSTR::null(),
            REG_SZ.0,
            Some(text.as_ptr().cast()),
            size_of_val(&*text) as u32,
        )
    })
}

/// Removes the key. `NotFound` if there is none, and an error if it has keys of its own.
pub fn remove(key: &str) -> io::Result<()> {
    // SAFETY: the key's name ends with a zero.
    check(unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, &HSTRING::from(key)) })
}
