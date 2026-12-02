use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;
use zip::CompressionMethod;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn build_apk(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let path = dir.join(name);
    let file = File::create(&path).unwrap();
    let mut writer = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (entry, content) in files {
        writer.start_file(*entry, options).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap();
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_what_update"))
        .args(args)
        .output()
        .expect("binary should run")
}

fn stdout_lines(output: &Output) -> Vec<String> {
    String::from_utf8(output.stdout.clone())
        .expect("stdout should be UTF-8")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Old and new APK pair used by most tests.
fn sample_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let old = build_apk(
        dir,
        "old.apk",
        &[
            ("assets/scripts/activity.lua", b"-- activity v1"),
            ("assets/scripts/battle.lua", b"-- battle v1"),
            ("assets/scripts/removed.lua", b"-- gone"),
            ("assets/images/login.png", b"\x89PNG\r\n\x1a\nold"),
            ("lib/arm64-v8a/libgame.so", b"\x7fELF old"),
            ("res/raw/blob.bin", &[0xFA, 0xBE, 0x01]),
            ("kept.txt", b"unchanged"),
        ],
    );
    let new = build_apk(
        dir,
        "new.apk",
        &[
            ("assets/scripts/activity.lua", b"-- activity v1"),
            ("assets/scripts/battle.lua", b"-- battle v2"),
            ("assets/scripts/new.lua", b"-- brand new"),
            ("assets/images/login.png", b"\x89PNG\r\n\x1a\nnew"),
            ("lib/arm64-v8a/libgame.so", b"\x7fELF new"),
            ("res/raw/blob.bin", &[0xAB, 0xCD, 0x01]),
            ("kept.txt", b"unchanged"),
        ],
    );
    (old, new)
}

#[test]
fn prints_all_changes_sorted_by_path() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        new.to_str().unwrap(),
    ]);

    assert!(output.status.success(), "stderr: {}", stderr_text(&output));
    assert_eq!(
        stdout_lines(&output),
        vec![
            "M /assets/images/login.png",
            "M /assets/scripts/battle.lua",
            "+ /assets/scripts/new.lua",
            "- /assets/scripts/removed.lua",
            "M /lib/arm64-v8a/libgame.so",
            "M /res/raw/blob.bin",
        ]
    );
    assert!(output.stderr.is_empty(), "stderr: {}", stderr_text(&output));
}

#[test]
fn identical_apks_print_nothing() {
    let dir = TempDir::new().unwrap();
    let (old, _) = sample_pair(dir.path());
    let copy = dir.path().join("copy.apk");
    std::fs::copy(&old, &copy).unwrap();

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        copy.to_str().unwrap(),
    ]);

    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn filters_by_extension() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        new.to_str().unwrap(),
        "--ext=lua",
    ]);

    assert_eq!(
        stdout_lines(&output),
        vec![
            "M /assets/scripts/battle.lua",
            "+ /assets/scripts/new.lua",
            "- /assets/scripts/removed.lua",
        ]
    );
}

#[test]
fn filters_by_magic_including_old_version() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        new.to_str().unwrap(),
        "--magic=FABE",
    ]);

    // blob.bin changed from FABE to ABCD: the old version matches.
    assert_eq!(stdout_lines(&output), vec!["M /res/raw/blob.bin"]);
}

#[test]
fn filters_by_path_prefix() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        new.to_str().unwrap(),
        "--path=/assets/scripts",
    ]);

    assert_eq!(
        stdout_lines(&output),
        vec![
            "M /assets/scripts/battle.lua",
            "+ /assets/scripts/new.lua",
            "- /assets/scripts/removed.lua",
        ]
    );
}

#[test]
fn combines_filters_with_and() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        new.to_str().unwrap(),
        "--ext=lua,bin",
        "--magic=FABE",
        "--path=/assets/scripts",
    ]);

    // blob.bin matches ext+magic but lives in /res/raw.
    assert!(stdout_lines(&output).is_empty());
}

#[test]
fn missing_apk_fails_without_stdout_noise() {
    let dir = TempDir::new().unwrap();
    let (old, _) = sample_pair(dir.path());

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        dir.path().join("missing.apk").to_str().unwrap(),
    ]);

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr_text(&output).contains("missing.apk"));
    assert!(!stderr_text(&output).contains("error: error"));
}

#[test]
fn non_zip_input_fails() {
    let dir = TempDir::new().unwrap();
    let (old, _) = sample_pair(dir.path());
    let bogus = dir.path().join("bogus.apk");
    std::fs::write(&bogus, b"not a zip at all").unwrap();

    let output = run(&[
        "--old",
        old.to_str().unwrap(),
        "--new",
        bogus.to_str().unwrap(),
    ]);

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(stderr_text(&output).contains("ZIP"));
}

#[test]
fn invalid_magic_fails_with_clear_message() {
    let dir = TempDir::new().unwrap();
    let (old, new) = sample_pair(dir.path());

    for magic in ["", "FAB", "XYZ1", "FABE,"] {
        let output = run(&[
            "--old",
            old.to_str().unwrap(),
            "--new",
            new.to_str().unwrap(),
            &format!("--magic={magic}"),
        ]);

        assert!(!output.status.success(), "magic `{magic}` should fail");
        assert!(output.stdout.is_empty());
        let stderr = stderr_text(&output);
        assert!(stderr.contains("magic"), "stderr for `{magic}`: {stderr}");
    }
}

#[test]
fn help_lists_every_option() {
    let output = run(&["--help"]);

    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    for option in ["--old", "--new", "--ext", "--magic", "--path"] {
        assert!(text.contains(option), "help should mention {option}");
    }
}

#[test]
fn requires_old_and_new() {
    let output = run(&[]);
    assert!(!output.status.success());
    assert!(stderr_text(&output).contains("--old"));
}
