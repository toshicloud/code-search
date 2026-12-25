//! Structural scanners for protobuf and WGSL. Tokens keep their source lines;
//! neither scanner recurses, even on incomplete or deeply nested input.

use std::collections::HashSet;
use std::sync::LazyLock;

use super::super::symbols::{SymbolDef, SymbolKind};
use super::{AstFileAnalysis, ImportEntry, IndexedSymbol, RefSite, is_test_file_path};

#[derive(Clone, Copy, PartialEq)]
enum Syntax {
    Proto,
    Wgsl,
}

fn syntax(path: &str) -> Option<Syntax> {
    let (stem, ext) = path.rsplit(['/', '\\']).next()?.rsplit_once('.')?;
    if stem.is_empty() {
        None
    } else if ext.eq_ignore_ascii_case("proto") {
        Some(Syntax::Proto)
    } else {
        ext.eq_ignore_ascii_case("wgsl").then_some(Syntax::Wgsl)
    }
}

pub(super) fn is_proto_or_wgsl_path(path: &str) -> bool {
    syntax(path).is_some()
}

pub(super) fn analyze_proto_or_wgsl(path: &str, content: &str) -> AstFileAnalysis {
    match syntax(path) {
        Some(Syntax::Proto) => analyze_proto(path, content),
        Some(Syntax::Wgsl) => analyze_wgsl(path, content),
        None => AstFileAnalysis::default(),
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: usize,
}

// Comments separate tokens. A quoted protobuf literal is one opaque token, including its quotes.
fn tokens(content: &str, syntax: Syntax) -> Vec<Token<'_>> {
    let mut result = Vec::new();
    let mut block_comment_depth = 0usize;
    for (row, line) in content.lines().enumerate() {
        let mut chars = line.char_indices().peekable();
        while let Some((start, c)) = chars.next() {
            if c == '/'
                && (block_comment_depth == 0 || syntax == Syntax::Wgsl)
                && chars.next_if(|&(_, ch)| ch == '*').is_some()
            {
                block_comment_depth += 1;
            } else if block_comment_depth != 0 {
                if c == '*' && chars.next_if(|&(_, ch)| ch == '/').is_some() {
                    block_comment_depth -= 1;
                }
            } else if c == '/' && chars.next_if(|&(_, ch)| ch == '/').is_some() {
                break;
            } else if !c.is_whitespace() && c != '\u{feff}' {
                let word = |ch: char| {
                    ch.is_alphanumeric() || ch == '_' || (syntax == Syntax::Proto && ch == '.')
                };
                if word(c) {
                    while chars.next_if(|&(_, ch)| word(ch)).is_some() {}
                } else if syntax == Syntax::Proto && matches!(c, '"' | '\'') {
                    while let Some((_, ch)) = chars.next() {
                        if ch == '\\' {
                            chars.next();
                        } else if ch == c {
                            break;
                        }
                    }
                } else if c == '-' {
                    chars.next_if(|&(_, ch)| ch == '>');
                }
                let end = chars.peek().map_or(line.len(), |&(i, _)| i);
                result.push(Token {
                    text: &line[start..end],
                    line: row + 1,
                });
            }
        }
    }
    result
}

fn ident(name: &str) -> bool {
    name.starts_with(|c: char| c == '_' || c.is_alphabetic())
        && name.chars().all(|c| c == '_' || c.is_alphanumeric())
}

#[derive(Default)]
struct Index<'a> {
    file: AstFileAnalysis,
    seen: HashSet<(usize, usize, &'a str, Option<&'a str>, bool)>,
    is_test: bool,
}

impl<'a> Index<'a> {
    fn define(
        &mut self,
        kind: SymbolKind,
        name: &str,
        start_line: usize,
        end_line: usize,
        parent: Option<usize>,
    ) -> usize {
        let container = parent.map(|i| self.file.symbols[i].def.name.clone());
        let index = self.file.symbols.len();
        self.file.symbols.push(IndexedSymbol {
            def: SymbolDef {
                name: name.to_owned(),
                kind,
                start_line,
                end_line,
            },
            container,
            is_test: self.is_test,
        });
        index
    }

    fn reference(
        &mut self,
        owner: usize,
        name: &'a str,
        line: usize,
        receiver: Option<&'a str>,
        is_call: bool,
    ) {
        if self.seen.insert((owner, line, name, receiver, is_call)) {
            self.file.refs.push(RefSite {
                target_name: name.to_owned(),
                receiver: receiver.map(str::to_owned),
                enclosing_symbol: Some(owner),
                line,
                is_call,
                is_in_test: self.is_test,
                is_implements: false,
            });
        }
    }

    fn proto_type(&mut self, owner: usize, token: Token<'a>) {
        let mut segments = token.text.trim_start_matches('.').rsplit('.');
        let name = segments.next().unwrap_or_default();
        if !ident(name) || PROTO_RESERVED.contains(name) {
            return;
        }
        let receiver = segments
            .next()
            .filter(|s| s.starts_with(|c: char| c.is_ascii_uppercase()));
        self.reference(owner, name, token.line, receiver, false);
    }

    fn proto_statement(
        &mut self,
        header: &[Token<'a>],
        end: Token,
        parent: Option<usize>,
    ) -> Option<usize> {
        use SymbolKind::*;
        let [first, second, rest @ ..] = header else {
            return None;
        };
        let enclosing = parent.map(|i| self.file.symbols[i].def.kind);
        let keyword = first.text;
        let mut name = second.text;
        let kind = match (enclosing, keyword) {
            (None, "package") => Module,
            (None, "import") => {
                let quoted = match name {
                    "public" | "weak" => rest.first()?.text,
                    _ => name,
                };
                let quote = quoted.chars().next().filter(|c| matches!(c, '"' | '\''))?;
                let path = quoted.strip_prefix(quote)?.strip_suffix(quote)?;
                let base = path.rsplit(['/', '\\']).next()?;
                let stem = base.rsplit_once('.').map_or(base, |(stem, _)| stem);
                self.file.imports.push(ImportEntry {
                    local_name: if stem.is_empty() { path } else { stem }.to_owned(),
                    imported_name: "*".to_owned(),
                    module_path: path.to_owned(),
                    is_reexport: name == "public",
                    line: first.line,
                });
                return None;
            }
            (None, "service") => Service,
            (Some(Service), "rpc") => Rpc,
            (None | Some(Message), "message") => Message,
            (None | Some(Message), "enum") => Enum,
            (Some(Message), "oneof") => Variant,
            (None | Some(Message), "extend") => {
                name = name.rsplit('.').next()?;
                Impl
            }
            (Some(Message | Variant | Impl), _) => {
                let owner = parent?;
                match keyword {
                    "option" | "reserved" | "extensions" | "syntax" | "edition" => {}
                    "map" if name == "<" => {
                        if let [key, comma, value, ..] = rest
                            && comma.text == ","
                        {
                            self.proto_type(owner, *key);
                            self.proto_type(owner, *value);
                        }
                    }
                    _ => {
                        let fields = if matches!(keyword, "optional" | "required" | "repeated") {
                            &header[1..]
                        } else {
                            header
                        };
                        if let [ty, field, eq, ..] = fields
                            && ident(field.text)
                            && eq.text == "="
                        {
                            self.proto_type(owner, *ty);
                        }
                    }
                }
                return None;
            }
            _ => return None,
        };
        if (kind != Module && !ident(name)) || (end.text != "{" && !matches!(kind, Rpc | Module)) {
            return None;
        }
        let idx = self.define(kind, name, first.line, end.line, parent);
        if kind == Impl {
            self.proto_type(idx, *second);
        } else if kind == Rpc {
            for group in rest.split(|t| t.text == "(").skip(1).take(2) {
                if let Some(ty) = group.iter().find(|t| t.text != "stream") {
                    self.proto_type(idx, *ty);
                }
            }
        }
        Some(idx)
    }
}

static PROTO_RESERVED: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    "double float int32 int64 uint32 uint64 sint32 sint64 fixed32 fixed64 sfixed32 sfixed64 bool
     string bytes package import public weak message enum service rpc returns stream oneof extend
     extensions reserved option syntax edition map optional required repeated group to max true false"
        .split_ascii_whitespace().collect()
});

pub(super) fn analyze_proto(path: &str, content: &str) -> AstFileAnalysis {
    let mut index = Index {
        is_test: is_test_file_path(path),
        ..Index::default()
    };
    let tokens = tokens(content, Syntax::Proto);
    let mut start = 0;
    // None marks an opaque scope (e.g. an aggregate option), not a new top level.
    let mut scopes: Vec<Option<usize>> = Vec::new();
    for (i, &token) in tokens.iter().enumerate() {
        match token.text {
            "}" => {
                if let Some(Some(owner)) = scopes.pop() {
                    index.file.symbols[owner].def.end_line = token.line;
                }
            }
            "{" | ";" => {
                let owner = match scopes.last() {
                    Some(None) => None,
                    parent => {
                        index.proto_statement(&tokens[start..i], token, parent.copied().flatten())
                    }
                };
                if token.text == "{" {
                    scopes.push(owner);
                }
            }
            _ => continue,
        }
        start = i + 1;
    }
    index.file
}

// Number of tokens through the matching closer (or EOF) for an opening delimiter.
fn balanced(tokens: &[Token], open: &str, close: &str) -> usize {
    let mut depth = 0;
    for (i, token) in tokens.iter().enumerate() {
        if token.text == open {
            depth += 1;
        } else if token.text == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
    }
    tokens.len()
}

fn text<'a>(tokens: &[Token<'a>], i: usize) -> &'a str {
    tokens.get(i).map_or("", |t| t.text)
}

fn after_attributes(tokens: &[Token], mut i: usize) -> usize {
    while text(tokens, i) == "@" && ident(text(tokens, i + 1)) {
        i += 2;
        if text(tokens, i) == "(" {
            i += balanced(&tokens[i..], "(", ")");
        }
    }
    i
}

pub(super) fn analyze_wgsl(path: &str, content: &str) -> AstFileAnalysis {
    use SymbolKind::*;
    let mut index = Index {
        is_test: is_test_file_path(path),
        ..Index::default()
    };
    let tokens = tokens(content, Syntax::Wgsl);
    let mut i = 0;
    while i < tokens.len() {
        let start = tokens[i].line;
        i = after_attributes(&tokens, i);
        let kind = match text(&tokens, i) {
            "fn" => Function,
            "struct" => Struct,
            "alias" => Type,
            "var" | "const" | "override" => Const,
            "{" => {
                i += balanced(&tokens[i..], "{", "}");
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        i += 1;
        if text(&tokens, i) == "<" && tokens[i - 1].text == "var" {
            i += balanced(&tokens[i..], "<", ">");
        }
        let name = text(&tokens, i);
        if !ident(name) {
            continue;
        }
        i += 1;
        let header = i;
        while i < tokens.len() && !matches!(tokens[i].text, "{" | ";" | "}") {
            i += 1;
        }
        let body = i;
        if text(&tokens, i) == "{" {
            i += balanced(&tokens[i..], "{", "}");
        } else if i < tokens.len() {
            i += 1;
        }
        let owner = index.define(kind, name, start, tokens[i - 1].line, None);
        wgsl_refs(&mut index, owner, &tokens[header..i], body - header);
    }
    index.file
}

fn wgsl_refs<'a>(index: &mut Index<'a>, owner: usize, tokens: &[Token<'a>], body: usize) {
    let def = &index.file.symbols[owner].def;
    let (kind, start) = (def.kind, def.start_line);
    let mut i = 0;
    let mut template_depth = 0usize;
    let mut expect_type = false;
    while i < tokens.len() {
        if tokens[i].text == "@" {
            i = after_attributes(tokens, i).max(i + 1);
            continue;
        }
        let Token { text: name, line } = tokens[i];
        let prev = text(tokens, i.wrapping_sub(1));
        let in_fn = kind == SymbolKind::Function && i > body;
        let call = in_fn && text(tokens, i + 1) == "(" && !matches!(prev, "." | ":" | "fn" | "@");
        if (call || expect_type)
            && ident(name)
            && !wgsl_builtin(name)
            && !(line == start && name == index.file.symbols[owner].def.name)
        {
            index.reference(owner, name, line, None, call);
        }
        expect_type = match name {
            ":" | "->" => true,
            "=" => matches!(kind, SymbolKind::Type | SymbolKind::Const),
            "<" if matches!(
                prev,
                "array" | "ptr" | "atomic" | "binding_array" | "bitcast" | "var"
            ) || prev.starts_with("texture_") =>
            {
                template_depth += 1;
                true
            }
            "," => template_depth > 0,
            ">" => {
                template_depth = template_depth.saturating_sub(1);
                false
            }
            _ => false,
        };
        i += 1;
    }
}

fn wgsl_builtin(name: &str) -> bool {
    static BUILTINS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
        "if else for while loop switch case default return break continue continuing discard const let
         var fn struct alias override enable requires diagnostic const_assert true false bool i32 u32
         f32 f16 array atomic ptr binding_array function private workgroup uniform storage read write
         sampler sampler_comparison vec2 vec2i vec2u vec2f vec2h vec3 vec3i vec3u vec3f vec3h
         vec4 vec4i vec4u vec4f vec4h
         mat2x2 mat2x2f mat2x2h mat2x3 mat2x3f mat2x3h mat2x4 mat2x4f mat2x4h
         mat3x2 mat3x2f mat3x2h mat3x3 mat3x3f mat3x3h mat3x4 mat3x4f mat3x4h
         mat4x2 mat4x2f mat4x2h mat4x3 mat4x3f mat4x3h mat4x4 mat4x4f mat4x4h
         texture_1d texture_2d texture_2d_array texture_3d texture_cube texture_cube_array
         texture_multisampled_2d texture_storage_1d texture_storage_2d texture_storage_2d_array
         texture_storage_3d texture_depth_2d texture_depth_2d_array texture_depth_cube
         texture_depth_cube_array texture_depth_multisampled_2d texture_external
         read_write handle push_constant abs acos acosh all any asin asinh atan atan2 atanh ceil clamp
         cos cosh cross degrees determinant distance dot exp exp2 extractBits faceForward floor fma
         fract frexp insertBits inverseSqrt ldexp length log log2 max min mix modf normalize pow
         quantizeToF16 radians reflect refract reverseBits round saturate select sign sin sinh
         smoothstep sqrt step tan tanh transpose trunc dpdx dpdy fwidth dpdxFine dpdyFine fwidthFine
         dpdxCoarse dpdyCoarse fwidthCoarse textureDimensions textureGather textureGatherCompare
         textureLoad textureNumLayers textureNumLevels textureNumSamples textureSample textureSampleBias
         textureSampleCompare textureSampleCompareLevel textureSampleGrad textureSampleLevel textureStore
         atomicLoad atomicStore atomicAdd atomicSub atomicMax atomicMin atomicAnd atomicOr atomicXor
         atomicExchange atomicCompareExchangeWeak workgroupBarrier storageBarrier textureBarrier
         arrayLength bitcast pack4x8snorm pack4x8unorm pack2x16snorm pack2x16unorm pack2x16float
         unpack4x8snorm unpack4x8unorm unpack2x16snorm unpack2x16unorm unpack2x16float countLeadingZeros
         countOneBits countTrailingZeros firstLeadingBit firstTrailingBit"
            .split_ascii_whitespace().collect()
    });
    BUILTINS.contains(name)
}
