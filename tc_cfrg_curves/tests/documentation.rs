//! The public API and the helpers on its secret paths document their timing: every function of
//! the files below, outside their tests, says "constant time" or "variable time", exactly one,
//! matched without case and across wrapped lines. The field arithmetic and the Edwards points
//! inside the crate state their timing per module instead.

/// Whether `line` declares a function, whatever its visibility.
fn declares_function(line: &str) -> bool {
    let line = ["pub(crate) ", "pub(super) ", "pub "]
        .iter()
        .find_map(|visibility| line.strip_prefix(visibility))
        .unwrap_or(line);
    let line = line.strip_prefix("const ").unwrap_or(line);
    line.starts_with("fn ")
}

/// Each function's doc comment, joined across lines, must name exactly one of the two timing
/// classes.
fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut count = 0;
    let mut missing = Vec::new();
    for line in source.lines().map(str::trim) {
        if line == "mod tests {" {
            break;
        }
        if let Some(comment) = line.strip_prefix("///") {
            docs.push_str(comment.trim());
            docs.push(' ');
            continue;
        }
        if line.starts_with("#[") || line.is_empty() || line.starts_with("//") {
            continue;
        }
        if declares_function(line) {
            count += 1;
            let docs = docs.to_ascii_lowercase();
            if docs.contains("constant time") == docs.contains("variable time") {
                missing.push(line.to_owned());
            }
        }
        docs.clear();
    }
    (count, missing)
}

#[test]
fn every_function_of_the_api_and_its_secret_paths_states_constant_or_variable_time() {
    for (name, source, minimum) in [
        (
            "agreement/x25519_agreement.rs",
            include_str!("../src/agreement/x25519_agreement.rs"),
            5,
        ),
        (
            "agreement/x448_agreement.rs",
            include_str!("../src/agreement/x448_agreement.rs"),
            5,
        ),
        ("error.rs", include_str!("../src/error.rs"), 1),
        (
            "generator/ed25519_key_pair_generator.rs",
            include_str!("../src/generator/ed25519_key_pair_generator.rs"),
            3,
        ),
        (
            "generator/ed448_key_pair_generator.rs",
            include_str!("../src/generator/ed448_key_pair_generator.rs"),
            3,
        ),
        (
            "generator/x25519_key_pair_generator.rs",
            include_str!("../src/generator/x25519_key_pair_generator.rs"),
            3,
        ),
        (
            "generator/x448_key_pair_generator.rs",
            include_str!("../src/generator/x448_key_pair_generator.rs"),
            3,
        ),
        (
            "params/ed25519_private_key.rs",
            include_str!("../src/params/ed25519_private_key.rs"),
            4,
        ),
        (
            "params/ed25519_public_key.rs",
            include_str!("../src/params/ed25519_public_key.rs"),
            2,
        ),
        (
            "params/ed448_private_key.rs",
            include_str!("../src/params/ed448_private_key.rs"),
            4,
        ),
        (
            "params/ed448_public_key.rs",
            include_str!("../src/params/ed448_public_key.rs"),
            2,
        ),
        (
            "params/key_generation_params.rs",
            include_str!("../src/params/key_generation_params.rs"),
            1,
        ),
        (
            "params/x25519_private_key.rs",
            include_str!("../src/params/x25519_private_key.rs"),
            4,
        ),
        (
            "params/x25519_public_key.rs",
            include_str!("../src/params/x25519_public_key.rs"),
            2,
        ),
        (
            "params/x448_private_key.rs",
            include_str!("../src/params/x448_private_key.rs"),
            4,
        ),
        (
            "params/x448_public_key.rs",
            include_str!("../src/params/x448_public_key.rs"),
            2,
        ),
        (
            "rfc7748/x25519.rs",
            include_str!("../src/rfc7748/x25519.rs"),
            8,
        ),
        ("rfc7748/x448.rs", include_str!("../src/rfc7748/x448.rs"), 8),
        (
            "rfc8032/ed25519.rs",
            include_str!("../src/rfc8032/ed25519.rs"),
            12,
        ),
        (
            "rfc8032/ed448.rs",
            include_str!("../src/rfc8032/ed448.rs"),
            12,
        ),
        (
            "signer/ed25519_ctx_signer.rs",
            include_str!("../src/signer/ed25519_ctx_signer.rs"),
            8,
        ),
        (
            "signer/ed25519_key.rs",
            include_str!("../src/signer/ed25519_key.rs"),
            3,
        ),
        (
            "signer/ed25519_ph_signer.rs",
            include_str!("../src/signer/ed25519_ph_signer.rs"),
            8,
        ),
        (
            "signer/with_context.rs",
            include_str!("../src/signer/with_context.rs"),
            5,
        ),
        (
            "signer/ed25519_signer.rs",
            include_str!("../src/signer/ed25519_signer.rs"),
            9,
        ),
        (
            "signer/ed448_key.rs",
            include_str!("../src/signer/ed448_key.rs"),
            3,
        ),
        (
            "signer/ed448_ph_signer.rs",
            include_str!("../src/signer/ed448_ph_signer.rs"),
            8,
        ),
        (
            "signer/ed448_signer.rs",
            include_str!("../src/signer/ed448_signer.rs"),
            8,
        ),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} functions scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
