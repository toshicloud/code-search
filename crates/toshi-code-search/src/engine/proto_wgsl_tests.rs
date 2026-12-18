//! Structural extraction through the non-grammar paths used by code search.

use super::proto_wgsl::{analyze_proto, analyze_wgsl};
use super::{AstFileAnalysis, AstLang, SymbolKind, analyze_file, is_parseable_path};

#[test]
fn proto_wgsl_paths_are_parseable_without_tree_sitter() {
    for path in ["a.proto", "shaders/a.wgsl", r"dir\api.PROTO", "SIM.WgSl"] {
        assert!(is_parseable_path(path));
        assert_eq!(AstLang::from_path(path), None);
        assert!(
            analyze_file(path, "message X {}\0fn x() {}")
                .symbols
                .is_empty()
        );
    }
    for path in [
        "dir.proto/readme",
        r"shaders.wgsl\README",
        "notproto",
        "api.proto.txt",
    ] {
        assert!(!is_parseable_path(path));
    }
}

fn symbols(file: &AstFileAnalysis) -> Vec<(&str, SymbolKind, Option<&str>, usize, usize)> {
    file.symbols
        .iter()
        .map(|sym| {
            let d = &sym.def;
            (
                d.name.as_str(),
                d.kind,
                sym.container.as_deref(),
                d.start_line,
                d.end_line,
            )
        })
        .collect()
}

fn refs(file: &AstFileAnalysis) -> Vec<(&str, usize, &str, Option<&str>, bool)> {
    file.refs
        .iter()
        .map(|site| {
            let owner = &file.symbols[site.enclosing_symbol.unwrap()].def;
            assert!((owner.start_line..=owner.end_line).contains(&site.line));
            (
                owner.name.as_str(),
                site.line,
                site.target_name.as_str(),
                site.receiver.as_deref(),
                site.is_call,
            )
        })
        .collect()
}

#[test]
fn proto_scopes_imports_fields_and_rpc_headers_keep_their_source_lines() {
    use SymbolKind::*;
    let source = r#"syntax = "proto3";
package acme.v1;
import "api/types.proto";
import public 'api/public_types.proto';
import weak "legacy.proto";
// message Bogus { {
message/* separator */Outer
{
  option (example) = "escaped \" message Fake {} }} //";
  /* } } message Nope {} */
  message Inner { required .acme.v1.UserId id = 1; }
  enum State { READY = 0; DONE = 1; }
  oneof payload {
    Outer.Inner nested = 2;
    string text = 3;
  }
  map<string, Order> orders = 4;
  optional State state = 5;
  repeated bytes data = 6;
  reserved 7, 8;
  extensions 100 to max;
  extend Foo.Bar { optional Order info = 100; }
}
service ChatService
{
  rpc Send(
    stream .acme.v1.SendRequest)
    returns (stream Outer.Inner);
  rpc Watch(Outer) returns (acme.v1.SendResponse)
  {
    option (http) = { post: '/{message Fake {}' };
  }
  rpc Ping(Empty) returns (Empty);
}
extend acme.v1.UserId { optional bool special = 100; }"#;
    let file = analyze_proto("tests/chat.proto", source);
    assert_eq!(file, analyze_file("tests/chat.PROTO", source));
    assert!(file.symbols.iter().all(|s| s.is_test));
    assert!(file.refs.iter().all(|r| r.is_in_test));
    assert_eq!(
        symbols(&file),
        [
            ("acme.v1", Module, None, 2, 2),
            ("Outer", Message, None, 7, 23),
            ("Inner", Message, Some("Outer"), 11, 11),
            ("State", Enum, Some("Outer"), 12, 12),
            ("payload", Variant, Some("Outer"), 13, 16),
            ("Bar", Impl, Some("Outer"), 22, 22),
            ("ChatService", Service, None, 24, 34),
            ("Send", Rpc, Some("ChatService"), 26, 28),
            ("Watch", Rpc, Some("ChatService"), 29, 32),
            ("Ping", Rpc, Some("ChatService"), 33, 33),
            ("UserId", Impl, None, 35, 35),
        ]
    );
    let imports = file
        .imports
        .iter()
        .map(|import| {
            assert_eq!(import.imported_name, "*");
            (
                import.local_name.as_str(),
                import.module_path.as_str(),
                import.is_reexport,
                import.line,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        imports,
        [
            ("types", "api/types.proto", false, 3),
            ("public_types", "api/public_types.proto", true, 4),
            ("legacy", "legacy.proto", false, 5),
        ]
    );
    assert_eq!(
        refs(&file),
        [
            ("Inner", 11, "UserId", None, false),
            ("payload", 14, "Inner", Some("Outer"), false),
            ("Outer", 17, "Order", None, false),
            ("Outer", 18, "State", None, false),
            ("Bar", 22, "Bar", Some("Foo"), false),
            ("Bar", 22, "Order", None, false),
            ("Send", 27, "SendRequest", None, false),
            ("Send", 28, "Inner", Some("Outer"), false),
            ("Watch", 29, "Outer", None, false),
            ("Watch", 29, "SendResponse", None, false),
            ("Ping", 33, "Empty", None, false),
            ("UserId", 35, "UserId", None, false),
        ]
    );
}

#[test]
fn wgsl_attributes_templates_calls_and_nested_blocks_keep_their_owners() {
    use SymbolKind::*;
    let source = r#"/* outer /* inner fn fake() {} */ still comment { */
struct Particle {
  pos: vec3<f32>,
  data: State,
}
alias Particles =
  array<Particle>;
const COUNT: u32 = 64u;
@id(0) override scale: f32 = 1.0;
var<uniform> state: Uniforms;
@group(0) @binding(0) var<storage, read_write> particles:
  Particles;
@vertex
fn vertex_main(@location(0) v: Vertex) -> @builtin(position) vec4f {
  return project(v);
}
@fragment fn shade() -> @location(0) Color { return lighting(); }
@compute
@workgroup_size(64)
fn step_particles(
  @builtin(global_invocation_id) id: vec3u,
)
{
  // fn bogus() { }
  var p: Particle;
  let ptr_to_p: ptr<function, Particle> = &p;
  if (id.x < COUNT) {
    for (var i = 0; i < 2; i++) {
      switch i { case 0: { integrate_velocity(p); } default: {} }
    }
  }
  let n = normalize(vec3(f32(id.x), abs(scale), 0.0));
  let a = other.method(); // not a free call
  workgroupBarrier();
}
fn/* split */integrate_velocity(p: Particle) -> Particle { return p; }"#;
    let file = analyze_wgsl("sim.wgsl", source);
    assert_eq!(file, analyze_file("sim.WGSL", source));
    assert!(file.symbols.iter().all(|s| !s.is_test));
    assert!(file.refs.iter().all(|r| !r.is_in_test));
    assert_eq!(
        symbols(&file),
        [
            ("Particle", Struct, None, 2, 5),
            ("Particles", Type, None, 6, 7),
            ("COUNT", Const, None, 8, 8),
            ("scale", Const, None, 9, 9),
            ("state", Const, None, 10, 10),
            ("particles", Const, None, 11, 12),
            ("vertex_main", Function, None, 13, 16),
            ("shade", Function, None, 17, 17),
            ("step_particles", Function, None, 18, 35),
            ("integrate_velocity", Function, None, 36, 36),
        ]
    );
    assert_eq!(
        refs(&file),
        [
            ("Particle", 4, "State", None, false),
            ("Particles", 7, "Particle", None, false),
            ("state", 10, "Uniforms", None, false),
            ("particles", 12, "Particles", None, false),
            ("vertex_main", 14, "Vertex", None, false),
            ("vertex_main", 15, "project", None, true),
            ("shade", 17, "Color", None, false),
            ("shade", 17, "lighting", None, true),
            ("step_particles", 25, "Particle", None, false),
            ("step_particles", 26, "Particle", None, false),
            ("step_particles", 29, "integrate_velocity", None, true),
            ("integrate_velocity", 36, "Particle", None, false),
        ]
    );
}

#[test]
fn wgsl_builtin_prefixes_do_not_hide_user_calls() {
    let source = r#"fn sampler_index() -> u32 { return 0u; }
fn vec3_project() -> vec3f { return vec3f(1.0); }
fn draw(s: sampler, tex: texture_2d<f32>) {
    let index = sampler_index();
    let projected = vec3_project();
}"#;
    let file = analyze_wgsl("draw.wgsl", source);
    assert_eq!(
        refs(&file),
        [
            ("draw", 4, "sampler_index", None, true),
            ("draw", 5, "vec3_project", None, true),
        ]
    );
}

#[test]
fn wgsl_unattached_attributes_and_non_declaration_blocks_do_not_leak() {
    let source = "@vertex\nbogus;\n{ fn hidden() {} }\n@compute fn run() { helper(); helper(); }";
    let file = analyze_wgsl("tests/sim.wgsl", source);
    assert_eq!(symbols(&file), [("run", SymbolKind::Function, None, 4, 4)]);
    assert_eq!(refs(&file), [("run", 4, "helper", None, true)]);
    assert!(file.symbols[0].is_test && file.refs[0].is_in_test);
}
