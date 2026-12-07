//! The policy errors are produced only where a `Refusal` is mapped: no other
//! source file may construct or name them, so no check can bypass the policy.

use std::fs;
use std::path::Path;

/// Files that define the policy errors: scanned by nobody.
const DEFINITION: &str = "error.rs";

/// The only functions that may name the policy errors: the ones that map a
/// `Refusal` to an error, the enrolment check, and the loader's reason table
/// (which only matches on them). Any other function in any file is scanned.
const MAPPING_FUNCTIONS: [(&str, &str); 5] = [
    ("private_fs.rs", "check_private_dir_with_uid"),
    ("private_fs.rs", "open_for_read"),
    ("private_fs.rs", "file_refusal"),
    ("machine.rs", "check_entry_with_uid"),
    ("document_loader.rs", "state_reason"),
];

fn non_test_part(text: &str) -> &str {
    text.split("\n#[cfg(test)]").next().unwrap()
}

/// `text` without the bodies of the named top-level functions.
fn without_functions(file: &str, text: &str) -> String {
    let mut rest = text.to_string();
    for (name, function) in MAPPING_FUNCTIONS {
        if name != file {
            continue;
        }
        let start = rest
            .find(&format!("\nfn {function}("))
            .or_else(|| {
                rest.find(&format!("\npub fn {function}("))
                    .or_else(|| rest.find(&format!("\npub(crate) fn {function}(")))
            })
            .unwrap_or_else(|| panic!("{file}: no top-level fn {function}"));
        let end = start + rest[start..].find("\n}\n").expect("function end") + 3;
        rest.replace_range(start..end, "");
    }
    rest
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
        if name == DEFINITION {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let scanned = without_functions(&name, non_test_part(&text));
        for needle in &needles {
            assert!(
                !scanned.contains(needle.as_str()),
                "{name} names {needle}: a policy error must be built where a refusal is mapped"
            );
        }
    }
    assert!(checked >= 8, "scanned {checked} source files");
}
