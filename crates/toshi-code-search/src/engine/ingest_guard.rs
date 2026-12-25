//! Ingest-time security guards for `code_search`: deny-at-ingest secret path filtering
//! (`GHSA-9jxj-7rw4-hfrv`), minified/pathological AST DoS detection (`tree-sitter#5807`), and
//! invisible-Unicode stripping (`RAG-Pull` / Rules File Backdoor). Pure `std`, zero filesystem
//! access.

use std::borrow::Cow;

/// Whether `c` is an invisible format character that can hide or reorder text: the soft hyphen (`U+00AD`), the
/// Arabic letter mark (`U+061C`), zero-width and directional marks (`U+200B..=U+200F`), line/paragraph separators
/// and bidi embeddings/overrides (`U+2028..=U+202E`), word joiners and bidi isolates (`U+2060..=U+206F`), the
/// byte-order mark (`U+FEFF`), and the Unicode Tags block (`U+E0000..=U+E007F`), which can spell hidden ASCII.
fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Maximum single-line byte length permitted before Tree-sitter AST parsing is skipped.
pub(crate) const MAX_AST_LINE_BYTES: usize = 8_192;
/// Minimum total file bytes required before the average-line-length minified heuristic triggers.
pub(crate) const MINIFIED_MIN_BYTES: usize = 4_096;
/// Average bytes per line above which a file `>= MINIFIED_MIN_BYTES` is treated as minified/generated.
pub(crate) const MINIFIED_AVG_LINE_BYTES: usize = 500;

/// The only dotenv basename endings (lowercase) that may be indexed: `.env.example` and `<name>.env.example`, and
/// the same for `sample` and `template`. Every other dotenv spelling, `.env.dist` included, may hold real values.
const SAFE_ENV_ENDINGS: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// Private key / certificate file extensions denied at ingest (lowercase).
const DENIED_SECRET_EXTENSIONS: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];

/// SSH private key basenames denied at ingest unless carrying a `.pub` suffix (lowercase).
const DENIED_SSH_KEY_STEMS: &[&str] = &["id_rsa", "id_ed25519", "id_ecdsa"];

/// Standalone credential / rc basenames denied at ingest (lowercase).
const DENIED_CREDENTIAL_NAMES: &[&str] =
    &[".npmrc", ".netrc", "_netrc", ".pypirc", ".dockercfg", "credentials.json"];

/// Returns `true` when `rel_path` names a secret/credential file that must be denied at ingest
/// before tokenization, AST parsing, or compressed content caching (preventing confirmation oracles).
///
/// Matches case-insensitively on the normalized basename after stripping invisible Unicode controls
/// so filenames cannot evade matching via zero-width or bidi characters.
pub fn is_denied_secret_path(rel_path: &str) -> bool {
    let clean = strip_invisible_unicode(rel_path);
    let Some(raw_base) = clean.split(['/', '\\']).rfind(|seg| !seg.is_empty()) else {
        return false;
    };
    let base = raw_base.to_ascii_lowercase();

    // `.env`, `.env.*`, `*.env` and `*.env.*`: a template ending is safe only as the whole dotenv part, so
    // `.env.local.example` stays out while `foo.env.example` is taken.
    if base.ends_with(".env") || base.contains(".env.") {
        let template = SAFE_ENV_ENDINGS
            .iter()
            .any(|ending| base.strip_suffix(ending).is_some_and(|stem| !stem.contains(".env")));
        if !template {
            return true;
        }
    }
    if DENIED_SECRET_EXTENSIONS.iter().any(|ext| base.ends_with(ext)) {
        return true;
    }
    if DENIED_SSH_KEY_STEMS.iter().any(|stem| {
        base == *stem || (base.starts_with(stem) && base.as_bytes().get(stem.len()) == Some(&b'.') && !base.ends_with(".pub"))
    }) {
        return true;
    }
    DENIED_CREDENTIAL_NAMES.contains(&base.as_str())
}

/// Returns `true` when `text` looks minified or contains an excessively long line that could stall
/// or blow Tree-sitter's C parser stack, so callers should skip AST parsing cleanly.
///
/// Any single line over [`MAX_AST_LINE_BYTES`] triggers unconditionally; the average-line-length
/// minified heuristic measures non-comment code lines so files with long prose comments still parse.
pub(crate) fn is_minified_or_pathological(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let mut code_bytes = 0usize;
    let mut code_lines = 0usize;
    for line in text.lines() {
        if line.len() > MAX_AST_LINE_BYTES {
            return true;
        }
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with("//") && !trimmed.starts_with("# ") {
            code_bytes += line.len();
            code_lines += 1;
        }
    }
    code_bytes >= MINIFIED_MIN_BYTES && code_bytes > code_lines.saturating_mul(MINIFIED_AVG_LINE_BYTES)
}

/// Strips invisible Unicode tag characters (`U+E0000..=U+E007F`), bidi override/isolate controls
/// (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), zero-width joiners/spaces
/// (`U+200B..=U+200D`, `U+2060`, `U+FEFF`), and other invisible format characters matched by
/// [`is_invisible_format_char`].
///
/// Zero-allocation fast path (`Cow::Borrowed`) when `s` is pure ASCII or contains no invisible chars.
pub(crate) fn strip_invisible_unicode(s: &str) -> Cow<'_, str> {
    if s.is_ascii() || !s.chars().any(is_invisible_format_char) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if !is_invisible_format_char(ch) {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CodeSearchIndex, ast, tokenize_code};

    #[test]
    fn secret_paths_denied_and_safe_templates_allowed() {
        for denied in [
            ".env",
            ".ENV",
            ".env.local",
            "sub/.env.production",
            "a\\b\\.env.staging",
            ".env.example.local",
            ".env.dist",
            ".env.defaults",
            ".env.schema",
            "foo.env",
            "foo.env.local",
            "deploy/FOO.Env.Prod",
            "deploy/.env.production.example",
            "foo\u{200B}.env",
            "certs/server.key",
            "certs/priv.PEM",
            "tls/bundle.p12",
            "tls/cert.pfx",
            "java/trust.jks",
            "android/release.keystore",
            "keys/id_rsa",
            "keys/id_rsa.bak",
            "keys/id_ed25519",
            "keys/id_ed25519.old",
            "keys/id_ecdsa",
            "keys/id_ecdsa.priv",
            "keys/id_rsa.env.example",
            ".npmrc",
            "nested/.netrc",
            "_netrc",
            ".pypirc",
            ".dockercfg",
            "secrets/credentials.json",
            ".env\u{200B}",
            "certs/server.key\u{FEFF}",
        ] {
            assert!(is_denied_secret_path(denied), "expected denied: {denied:?}");
        }

        for allowed in [
            ".env.example",
            ".env.sample",
            ".env.template",
            "foo.env.example",
            "deploy/foo.env.sample",
            "deploy/foo.env.TEMPLATE",
            "src/environment.rs",
            "keys/id_rsa.pub",
            "keys/id_ed25519.pub",
            "keys/id_ecdsa.pub",
            "src/env.rs",
            "src/keystore_loader.rs",
            "src/key_handler.ts",
            "notes/pem_format.md",
            "src/id_rsa_parser.rs",
            "",
        ] {
            assert!(!is_denied_secret_path(allowed), "expected allowed: {allowed:?}");
        }
    }

    #[test]
    fn minified_and_long_line_detection_bounds_ast_input() {
        assert!(!is_minified_or_pathological(""));
        assert!(!is_minified_or_pathological("fn normal() { println!(\"hello\"); }\n"));

        // Single line over 8,192 bytes triggers immediately even below 10 KiB.
        let long_line = format!("const x = \"{}\";", "a".repeat(MAX_AST_LINE_BYTES));
        assert!(is_minified_or_pathological(&long_line));

        // 10 lines of 600 bytes each (>= 4096 total, avg > 500) -> minified.
        let minified = (0..10).map(|i| format!("var v{i}=\"{}\";", "z".repeat(590))).collect::<Vec<_>>().join("\n");
        assert!(minified.len() >= MINIFIED_MIN_BYTES);
        assert!(is_minified_or_pathological(&minified));

        // Normal multi-line file over 4096 bytes with short lines -> allowed.
        let normal_big = (0..200).map(|i| format!("pub fn func_{i}(x: i32) -> i32 {{ x + {i} }}")).collect::<Vec<_>>().join("\n");
        assert!(normal_big.len() >= MINIFIED_MIN_BYTES);
        assert!(!is_minified_or_pathological(&normal_big));
    }

    #[test]
    fn strip_invisible_unicode_zero_alloc_on_clean_and_strips_attacks() {
        let ascii = "pub fn handle_request(id: &str) -> bool { true }";
        assert!(matches!(strip_invisible_unicode(ascii), Cow::Borrowed(_)));

        let normal_utf8 = "/// 解析器 — résumé 🚀 ┌──┐ → ok";
        assert!(matches!(strip_invisible_unicode(normal_utf8), Cow::Borrowed(_)));
        assert_eq!(strip_invisible_unicode(normal_utf8), normal_utf8);

        // Unicode tag smuggling (U+E0001, U+E0073..), bidi overrides/isolates, zero-width, BOM.
        let poisoned = "foo\u{E0001}\u{E0073}\u{E007F}\u{202E}bar\u{200B}\u{200C}\u{200D}\u{200E}\u{200F}\u{061C}\u{2060}\u{2066}\u{2069}\u{FEFF}baz";
        assert_eq!(strip_invisible_unicode(poisoned), "foobarbaz");
    }

    #[test]
    fn index_denies_secret_files_at_ingest_with_zero_search_oracle() {
        let mut idx = CodeSearchIndex::new();
        assert!(!idx.upsert_file(".env", "STRIPE_SECRET_KEY=sk_live_supersecret_999\n"));
        assert!(!idx.upsert_file(".env.local", "DB_PASS=ultra_secret_password_777\n"));
        assert!(!idx.upsert_file("sub/.env.production", "JWT_SIGNING_SECRET=prod_jwt_888\n"));
        assert!(!idx.upsert_file("certs/server.key", "-----BEGIN PRIVATE KEY-----\nMYKEYDATA\n"));
        assert!(!idx.upsert_file("certs/priv.pem", "-----BEGIN RSA PRIVATE KEY-----\nPEMDATA\n"));
        assert!(!idx.upsert_file("keys/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nRSADATA\n"));
        assert!(!idx.upsert_file(".npmrc", "//registry.npmjs.org/:_authToken=npm_secret_123\n"));
        assert!(idx.is_empty());

        for needle in ["sk_live_supersecret_999", "ultra_secret_password_777", "prod_jwt_888", "MYKEYDATA", "PEMDATA", "RSADATA", "npm_secret_123"] {
            assert!(idx.search(needle, 10).is_empty(), "secret oracle leaked for {needle}");
        }

        // Safe templates, public keys, and normal source files index normally.
        assert!(idx.upsert_file(".env.example", "STRIPE_SECRET_KEY=alpha_example_fixture\n"));
        assert!(idx.upsert_file(".env.template", "DB_PASS=beta_template_fixture\n"));
        assert!(idx.upsert_file("keys/id_ed25519.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI gamma_pubkey_marker\n"));
        assert!(idx.upsert_file("src/env.rs", "pub fn load_env_config() -> &'static str { \"ok\" }\n"));
        assert_eq!(idx.len(), 4);
        assert_eq!(idx.search("alpha_example_fixture", 5)[0].path, ".env.example");
        assert_eq!(idx.search("beta_template_fixture", 5)[0].path, ".env.template");
        assert_eq!(idx.search("gamma_pubkey_marker", 5)[0].path, "keys/id_ed25519.pub");
        assert_eq!(idx.search("load_env_config", 5)[0].path, "src/env.rs");
    }

    #[test]
    fn minified_js_skips_ast_and_normal_rust_still_parses() {
        let minified_js = format!("function hiddenMinified(){{return \"{}\";}}", "x".repeat(10_000));
        let skipped = ast::analyze_file("dist/bundle.js", &minified_js);
        assert!(skipped.symbols.is_empty());
        assert!(!ast::last_parse_timed_out(), "minified skip must not wait on parse timeout");

        let normal_rs = "pub fn parse_header(raw: &str) -> bool { !raw.is_empty() }\n";
        let parsed = ast::analyze_file("src/header.rs", normal_rs);
        assert!(parsed.symbols.iter().any(|s| s.def.name == "parse_header"));
    }

    #[test]
    fn invisible_unicode_is_stripped_during_tokenization_and_indexing() {
        let tokens = tokenize_code("auth\u{200B}Token \u{E0001}\u{E0061}verify\u{202E}Sig");
        assert!(tokens.contains(&"authtoken".to_owned()), "{tokens:?}");
        assert!(tokens.contains(&"verifysig".to_owned()), "{tokens:?}");

        let mut idx = CodeSearchIndex::new();
        let src = "// \u{E0001}\u{E0070}\u{E0077}\u{E006E} doc\npub fn compute_digest() {\n    let tag = \"check\u{200B}sum\u{202E}\";\n}\n";
        assert!(idx.upsert_file("src/digest.rs", src));
        let hits = idx.search("checksum", 5);
        assert_eq!(hits.len(), 1, "zero-width char must not split indexed token");
        assert_eq!(hits[0].path, "src/digest.rs");
    }

    #[test]
    fn reopen_shard_rejects_denied_secret_manifests_and_pre_i2_v2_shards() {
        use std::collections::BTreeMap;

        use crate::sha256::{sha256_bytes, sha256_hex};

        use super::super::shard::{
            FIELD_COUNT, ShardDocInput, ShardFieldInput, ShardGraphInput, ShardInput, write_shard,
        };
        use crate::shard_store::{InMemoryShardStore, IndexShardStore};

        let store = InMemoryShardStore::new();
        let src_text = "pub fn safe_entry() {}\n";
        let env_text = "API_SECRET=shard_leaked_secret_token_99\n";
        let src_hex = sha256_hex(src_text.as_bytes());
        let env_hex = sha256_hex(env_text.as_bytes());
        let src_ascii = format!("sha256:{src_hex}");
        let env_ascii = format!("sha256:{env_hex}");

        // Hand-built current-version shard holding a denied `.env` doc alongside a clean doc.
        let secret_posting = [(1u32, 1u32)];
        let fields: [ShardFieldInput<'_>; FIELD_COUNT] = [
            ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
            ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
            ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
            ShardFieldInput { total_tokens: 0, doc_count: 0, postings: vec![] },
            ShardFieldInput { total_tokens: 1, doc_count: 1, postings: vec![(0, &secret_posting[..])] },
        ];
        let poisoned = write_shard(&ShardInput {
            docs: vec![
                ShardDocInput {
                    doc_id: 0,
                    path: "src/lib.rs",
                    content: src_text.as_bytes(),
                    raw_len: src_text.len(),
                    content_deflated: false,
                    precomputed_trigrams: None,
                    sha256: Some(sha256_bytes(src_text.as_bytes())),
                    sha256_ascii: Some(&src_ascii),
                    total_lines: 1,
                    field_lens: [0, 0, 0, 0, 0],
                    is_test_file: false,
                    body_truncated: false,
                    class: Default::default(),
                    fallback_symbols: &[],
                    fallback_symbol_is_test: &[],
                },
                ShardDocInput {
                    doc_id: 1,
                    path: ".env",
                    content: env_text.as_bytes(),
                    raw_len: env_text.len(),
                    content_deflated: false,
                    precomputed_trigrams: None,
                    sha256: Some(sha256_bytes(env_text.as_bytes())),
                    sha256_ascii: Some(&env_ascii),
                    total_lines: 1,
                    field_lens: [0, 0, 0, 0, 1],
                    is_test_file: false,
                    body_truncated: false,
                    class: Default::default(),
                    fallback_symbols: &[],
                    fallback_symbol_is_test: &[],
                },
            ],
            terms: vec!["shard_leaked_secret_token_99"],
            fields,
            graph: ShardGraphInput::default(),
        })
        .expect("valid shard bytes");
        assert!(store.store_shard("poisoned", &poisoned).is_some());

        let manifest_with_secret = BTreeMap::from([
            (".env".to_owned(), env_hex),
            ("src/lib.rs".to_owned(), src_hex.clone()),
        ]);
        let mut reopened = CodeSearchIndex::new();
        assert!(!reopened.reopen_shard(&store, "poisoned", &manifest_with_secret));
        assert!(reopened.is_empty());
        assert!(reopened.search("shard_leaked_secret_token_99", 5).is_empty());

        // Pre-I2 v2 shard (clean file only, header version 2 with valid SHA-256 trailer) is also rejected.
        let mut clean = CodeSearchIndex::new();
        assert!(clean.upsert_file("src/lib.rs", src_text));
        assert!(clean.seal_to_shard(&store, "clean"));
        let mut v2_bytes = store.load_shard("clean").expect("clean shard").as_ref().as_ref().to_vec();
        v2_bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        let body = v2_bytes.len() - 32;
        let digest = sha256_bytes(&v2_bytes[..body]);
        v2_bytes[body..].copy_from_slice(&digest);
        assert!(store.store_shard("pre-i2-v2", &v2_bytes).is_some());

        let clean_manifest = BTreeMap::from([("src/lib.rs".to_owned(), src_hex)]);
        let mut from_v2 = CodeSearchIndex::new();
        assert!(!from_v2.reopen_shard(&store, "pre-i2-v2", &clean_manifest));
        assert!(from_v2.is_empty());

        // Current-version v3 shard with only allowed paths still reopens normally.
        let mut from_v3 = CodeSearchIndex::new();
        assert!(from_v3.reopen_shard(&store, "clean", &clean_manifest));
        assert_eq!(from_v3.len(), 1);
        assert_eq!(from_v3.search("safe_entry", 5)[0].path, "src/lib.rs");
    }
}
