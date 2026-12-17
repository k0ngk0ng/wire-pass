use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/macos_bio.m");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out_dir = match env::var("OUT_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(err) => {
            eprintln!("missing OUT_DIR: {err}");
            std::process::exit(1);
        }
    };
    let obj_path = out_dir.join("macos_bio.o");
    let lib_path = out_dir.join("libwirepass_macos_bio.a");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        _ => "",
    };
    let mut cc = Command::new("clang");
    cc.args(["-fobjc-arc", "-O2", "-c", "src/macos_bio.m", "-o"]);
    cc.arg(&obj_path);
    if !arch.is_empty() {
        cc.args(["-arch", arch]);
    }
    let cc_status = match cc.status() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to run clang: {err}");
            std::process::exit(1);
        }
    };
    if !cc_status.success() {
        eprintln!("clang failed with status {cc_status}");
        std::process::exit(1);
    }
    let ar_status = match Command::new("ar")
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
    {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to run ar: {err}");
            std::process::exit(1);
        }
    };
    if !ar_status.success() {
        eprintln!("ar failed with status {ar_status}");
        std::process::exit(1);
    }
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=wirepass_macos_bio");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
