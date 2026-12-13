use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use tree_sitter::{Language, Node, Parser};

#[derive(Deserialize)]
struct Request {
    language: String,
    source: String,
}

#[derive(Serialize)]
struct Hit {
    line: usize,
    text: String,
    is_string: bool,
}

#[derive(Serialize)]
struct Response {
    matches: Vec<Hit>,
    error: Option<String>,
}

fn language_for(name: &str) -> Option<Language> {
    match name {
        "python" => Some(tree_sitter_python::LANGUAGE.into()),
        "java" => Some(tree_sitter_java::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "cpp" => Some(tree_sitter_cpp::LANGUAGE.into()),
        "rust" => Some(tree_sitter_rust::LANGUAGE.into()),
        _ => None,
    }
}

fn contains_crypto_marker(text: &str) -> bool {
    let value = text.to_ascii_lowercase();
    [
        "md5",
        "sha1",
        "sha-1",
        "sha224",
        "sha-224",
        "sha256",
        "sha-256",
        "sha384",
        "sha-384",
        "sha512",
        "sha-512",
        "sha3",
        "des",
        "rc4",
        "arc4",
        "rc2",
        "blowfish",
        "rsa",
        "dsa",
        "dh",
        "ecdsa",
        "ecdh",
        "ed25519",
        "x25519",
        "aes",
        "chacha20",
        "mlkem",
        "ml-kem",
        "mldsa",
        "ml-dsa",
        "slh-dsa",
        "kyber",
        "dilithium",
        "secp",
        "prime256",
        "p256",
        "p384",
        "p521",
        "generate_private_key",
        "tls10",
        "tls11",
        "tls12",
        "tls13",
        "sslv",
        "tlsv",
    ]
    .iter()
    .any(|marker| value.contains(marker))
}

fn is_string_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "system_lib_string"
            | "char_literal"
    )
}

fn is_qualified_kind(kind: &str) -> bool {
    matches!(
        kind,
        "attribute"
            | "attribute_expression"
            | "field_expression"
            | "dotted_name"
            | "import_declaration"
            | "import_from"
            | "import_from_statement"
            | "import_statement"
            | "import_spec"
            | "member_expression"
            | "qualified_identifier"
            | "scoped_identifier"
            | "selector_expression"
    )
}

fn is_identifier_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "field_identifier"
            | "type_identifier"
            | "package_identifier"
            | "namespace_identifier"
            | "constant"
    )
}

fn walk(node: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }

    if is_string_kind(kind) {
        if let Ok(text) = node.utf8_text(source.as_bytes())
            && contains_crypto_marker(text)
        {
            hits.push(Hit {
                line: node.start_position().row + 1,
                text: text.to_owned(),
                is_string: true,
            });
        }
        return;
    }

    let is_identifier =
        is_qualified_kind(kind) || (node.child_count() == 0 && is_identifier_kind(kind));
    if is_identifier
        && let Ok(text) = node.utf8_text(source.as_bytes())
        && text.len() <= 160
        && contains_crypto_marker(text)
    {
        hits.push(Hit {
            line: node.start_position().row + 1,
            text: text.to_owned(),
            is_string: false,
        });
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            walk(child, source, hits);
        }
    }
}

fn scan(request: Request) -> Response {
    let Some(language) = language_for(&request.language) else {
        return Response {
            matches: Vec::new(),
            error: Some(format!(
                "unsupported Tree-sitter language: {}",
                request.language
            )),
        };
    };

    let mut parser = Parser::new();
    if let Err(error) = parser.set_language(&language) {
        return Response {
            matches: Vec::new(),
            error: Some(format!(
                "cannot initialize {} parser: {error}",
                request.language
            )),
        };
    }

    let Some(tree) = parser.parse(&request.source, None) else {
        return Response {
            matches: Vec::new(),
            error: Some("Tree-sitter returned no syntax tree".to_owned()),
        };
    };

    let mut matches = Vec::new();
    walk(tree.root_node(), &request.source, &mut matches);
    Response {
        matches,
        error: None,
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let response = match line {
            Ok(line) => match serde_json::from_str::<Request>(&line) {
                Ok(request) => scan(request),
                Err(error) => Response {
                    matches: Vec::new(),
                    error: Some(format!("invalid scanner request: {error}")),
                },
            },
            Err(error) => Response {
                matches: Vec::new(),
                error: Some(format!("cannot read scanner request: {error}")),
            },
        };
        if serde_json::to_writer(&mut stdout, &response).is_err()
            || writeln!(stdout).is_err()
            || stdout.flush().is_err()
        {
            break;
        }
    }
}
