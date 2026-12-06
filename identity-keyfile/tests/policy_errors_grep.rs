//! The policy errors are produced only where a `Refusal` is mapped: no other
//! source file may construct or name them, so no check can bypass the policy.

use std::fs;
use std::path::Path;

/// Source files allowed to name the policy errors: the definition, the
/// primitives that map a refusal, the enrolment check, and the loader's reason
/// table (which only matches on them).
const ALLOWED: [&str; 4] = [
    "error.rs",
    "private_fs.rs",
    "machine.rs",
    "document_loader.rs",
];

fn non_test_part(text: &str) -> &str {
    text.split("#[cfg(test)]").next().unwrap()
}

#[test]
fn only_the_policy_produces_policy_errors() {
    let needles = [
        ["Insecure", "Dir("].concat(),
        ["Insecure", "File("].concat(),
        ["Wrong", "Owner("].concat(),
        ["Dir", "Insecure"].concat(),
        ["Dir", "Owner"].concat(),
    ];
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0;
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        checked += 1;
        if ALLOWED.contains(&name.as_str()) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for needle in &needles {
            assert!(
                !non_test_part(&text).contains(needle.as_str()),
                "{name} names {needle}: a policy error must come from the policy decision"
            );
        }
    }
    assert!(checked >= 8, "scanned {checked} source files");
}
