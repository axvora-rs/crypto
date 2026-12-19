//! Stubbed localization: returns the message ID (and formatted args) as plain text.
//! This fork removes i18n-embed/basic-toml to satisfy RustSec RUSTSEC-2026-0374
//! for AXVORA's non-CLI usage. Upstream: age 0.13.0 (str4d/rage), MIT OR Apache-2.0.

#[doc(hidden)]
#[macro_export]
macro_rules! fl {
    ($message_id:literal) => {{
        String::from($message_id)
    }};
    ($message_id:literal, $($key:ident = $value:expr),* $(,)?) => {{
        let mut s = String::from($message_id);
        $( { s.push(' '); s.push_str(stringify!($key)); s.push('='); s.push_str(&format!("{}", $value)); } )*
        s
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! wfl {
    ($f:ident, $message_id:literal) => {
        write!($f, "{}", $crate::fl!($message_id))
    };
    ($f:ident, $message_id:literal, $($args:tt)*) => {
        write!($f, "{}", $crate::fl!($message_id, $($args)*))
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! wlnfl {
    ($f:ident, $message_id:literal) => {
        writeln!($f, "{}", $crate::fl!($message_id))
    };
    ($f:ident, $message_id:literal, $($args:tt)*) => {
        writeln!($f, "{}", $crate::fl!($message_id, $($args)*))
    };
}
