// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "{} {} ({})",
            pacgate_core::APP_NAME,
            env!("CARGO_PKG_VERSION"),
            pacgate_win32::PLATFORM_NAME
        );
        return;
    }

    println!(
        "{} {} — bootstrap placeholder (implementation pending)",
        pacgate_core::APP_NAME,
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_version_is_non_empty() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
        assert_eq!(pacgate_core::APP_NAME, "pacgate");
    }
}
