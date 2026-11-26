//! UNØ Rust interpreter v0.1, independent of JavaScript implementation.
//! No eval, FFI, network API, module loader, environment access or filesystem
//! capability is exposed to UNØ programs. CLI file reads are host-only.
//! Research prototype: NOT a formally verified sandbox or production runtime.
pub mod web;
pub mod server;
pub mod server_protocol;
pub mod readonly;
mod lexer;
mod parser;
mod query;
pub use query::{Query, Predicate};
mod functions;
pub use parser::{parse, DeclaredType, Expr, Statement};
pub use functions::{FunctionDef, FunctionStmt};
mod vm;
use vm::Vm;
pub use vm::run;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub const MAX_SOURCE_UTF16: usize = 65_536;
// UTF-8 file guard allows 3-byte BMP chars; semantic limit matches JS length.
pub const MAX_SOURCE_BYTES: usize = 3 * MAX_SOURCE_UTF16;
pub const MAX_TOKENS: usize = 12_000;
pub const MAX_DEPTH: usize = 64;
pub const MAX_STEPS: usize = 20_000;
pub const MAX_REPEAT: i64 = 1_000;
pub const MAX_LIST: usize = 64;
pub const MAX_RECORD_FIELDS: usize = 6;
pub const MAX_RECORD_ID: u32 = 4096;
pub const MAX_LIST_ITEM_UTF16: usize = 256;
pub const MAX_STRING_UTF16: usize = 8_192;
pub const MAX_OUTPUT_UTF16: usize = 65_536;
pub const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

pub type UnResult<T> = Result<T, String>;
fn err<T>(message: impl Into<String>) -> UnResult<T> { Err(message.into()) }

fn utf16_len(value: &str) -> usize { value.encode_utf16().count() }

mod stdlib;
pub use stdlib::{TaskRecord,FieldKind,FieldDef,GenericRecord,RecordSet,
 validate_record_value,raw_record_value,valid_read_namespace,parse_record_schema};
mod value;
pub use value::Value;

#[cfg(test)]
mod tests {
    #[test] fn server_side_language_parses_but_never_grants_host_power() {
        let src=r#"page "Orders" route "/orders" template "orders.html"
            dos orders = recordset("title:text","unit:int","quantity:int","total:int")
            search orders "title" crud orders
            on get { if request_query != "" { respond request_query } }
            on post { require field_quantity > 0 "invalid quantity"
                let subtotal = field_unit * field_quantity
                if subtotal >= 10000 { set field_total = subtotal - 1000 }
                else { set field_total = subtotal }
            }"#;
        assert!(super::parse(src).is_ok(),"Rust parser must accept P2 server grammar");
        assert!(super::run(src).unwrap_err().contains("Server-side"));
        let invalid=["on put { respond \"x\" }","dos x = 10","require true false"];
        for source in invalid {assert!(super::parse(source).is_err(),"{source}");}
    }
    use super::*;
    #[test] fn function_blocks_static_flow_and_local_scope() {
        let f="fn calc(q:int,p:int)->int {let s=q*p; if q==0 {return 0;} if s>=1000 {let d:int=100; set s=s-d;} else {let d=10;set s=s-d;} return s;}";
        assert_eq!(run(&format!("{f} let s=99; print calc(12,350); print calc(1,350); print calc(0,350); print s;")).unwrap(),"4100\n340\n0\n99");
        assert_eq!(run("fn a(b:bool)->bool{if b{return false;}else{return true;}} print a(true);").unwrap(),"false");
        for s in ["fn a(b:bool)->int{if b{return 1;}}","fn a(b:bool)->int{if b{return 1;}else{return \"x\";}}",
            "fn a()->int{if 1{return 1;}return 2;}","fn a()->int{let x:bool=1;return 1;}",
            "fn a()->int{let x=1;set x=\"1\";return x;}","fn a(b:bool)->int{if b{let x=1;}return x;}",
            "fn a(x:int)->int{if true{let x=2;}return x;}","fn a()->int{return 1;let x=2;}",
            "fn a()->int{if false{set outer=1;}return 1;}","fn a()->int{repeat 1{return 1;}return 2;}"] {
            assert!(parse(s).is_err(),"{s}");
        }
    }
    #[test] fn pure_scalar_functions_check_types_and_scope() {
        let f="fn amount(q:int,p:int)->int {return q*p;}";
        assert_eq!(run(&format!("{f} let q=12; print amount(q,350); print q;")).unwrap(),"4200\n12");
        assert_eq!(run(&format!("{f} print amount(amount(2,3),7);")).unwrap(),"42");
        assert_eq!(run("fn hello(x:text)->text{return \"Hi \"+x;} print hello(\"there\");").unwrap(),"Hi there");
        assert!(run(&format!("{f} print amount(\"12\",350);")).is_err());
        for s in ["fn bad(x:int)->text{return x;}","fn bad(x:int)->int{return x+\"1\";}",
            "fn bad(x:int,x:int)->int{return x;}","fn bad()->int{return secret;}",
            "fn bad()->int{return bad();}","fn bad()->int{return size(records.read(\"private\"));}",
            "if true {fn bad()->int{return 1;}}","fn bad()->int{return 1; print 2;}"] {
            assert!(parse(s).is_err(),"{s}");
        }
    }
    #[test] fn scalar_annotations_are_optional_and_strict() {
        assert_eq!(run("let x:int=2; let n=3; let b:bool=true; if (b) {set x=x*n;} print x;").unwrap(),"6");
        assert_eq!(run("let t:text=\"hello\"; print t;").unwrap(),"hello");
        for s in ["let x:int=\"2\"","let x:bool=1","let x:text=false","let x:int=[]",
            "let a=\"x\"; let b:int=a","let x:int=1; set x=\"2\"","let x:float=1",
            "let x:\"int\"=1","let x:int","let x:int=1; set x:int=2"] {
            assert!(run(s).is_err(),"{s}");
        }
    }
    #[test] fn records_read_requires_authorized_literal_grant() {
        let source="let people=records.read(\"contacts\") print size(people) rows people";
        assert!(parse(source).is_ok());
        assert!(run(source).unwrap_err().contains("capability denied"));
        for src in [
            "let x=records.read(\"private\") rows x",
            "let x=records.read(\"../private\") rows x",
            "let x=records.read(\"/etc/passwd\") rows x"
        ] {assert!(run(src).unwrap_err().contains("capability denied"));}
        for src in [
            "let x=records.read(a)",
            "let x=records.get(\"contacts\")",
            "let x=records.read(3)",
            "let x=records.read(\"contacts\", \"other\")"
        ] {assert!(parse(src).is_err(),"{src}");}
    }
    #[test] fn records_read_is_immutable_and_not_a_general_io_primitive() {
        assert!(run("let x=records.read(\"contacts\") insert x (\"A\")").is_err());
        assert!(run("let x=records.read(\"contacts\") set x=recordset(\"name:text\")").is_err());
        assert!(!valid_read_namespace("../other"));
        assert!(!valid_read_namespace("UPPER"));
        assert!(!valid_read_namespace(""));
        assert!(valid_read_namespace("contacts"));
        assert!(valid_read_namespace("audit-demo"));
    }

    #[test] fn js_whitespace_including_bom() {
        assert_eq!(run("\u{FEFF}print\u{00A0}1").unwrap(), "1");
        assert!(parse("print\u{0085}1").is_err());
    }
    #[test] fn list_push_pop_size_and_items() {
        assert_eq!(run("let t=[] push t \"A\" push t \"B\" print size(t) items t pop t print size(t) items t").unwrap(),
            "2\nA\nB\n1\nA");
    }
    #[test] fn list_rejects_bad_types_and_empty_pop() {
        assert!(run("let t=[] push t 1").is_err());
        assert!(run("let t=[] pop t").is_err());
        assert!(run("let t=[] print t").is_err());
        assert!(run("let t=[] print t==t").is_err());
        assert!(run("print size(1)").is_err());
    }
    #[test] fn list_size_limit_is_enforced() {
        assert_eq!(run("let t=[] repeat 64 { push t \"x\" } print size(t)").unwrap(), "64");
        assert!(run("let t=[] repeat 65 { push t \"x\" }").unwrap_err().contains("List item limit"));
        let src = format!("let t=[] push t \"{}\"", "x".repeat(257));
        assert!(run(&src).is_err());
    }
    #[test] fn list_mutations_are_type_safe() {
        assert!(run("let t=[] set t=\"bad\"").is_err());
        assert!(run("let x=\"a\" push x \"X\"").is_err());
        assert!(run("let t=[\"x\"]").is_err());
        assert_eq!(run("let t=[] if size(t)>0 { pop t } else { push t \"safe\" } items t").unwrap(), "safe");
    }

    #[test] fn typed_tasks_add_size_cards() {
        assert_eq!(run("let t=tasklist() add t \"One\" \"note\" add t \"Two\" \"\" print size(t) cards t").unwrap(),
            "2\nOne | note | false\nTwo |  | false");
    }
    #[test] fn typed_tasks_reject_wrong_types() {
        assert!(run("let t=tasklist() add t 7 \"note\"").is_err());
        assert!(run("let t=tasklist() add t \"\" \"note\"").is_err());
        assert!(run("let t=tasklist() add t \"name\" false").is_err());
        assert!(run("let t=[] add t \"name\" \"note\"").is_err());
        assert!(run("let t=tasklist() print t").is_err());
        assert!(run("let t=tasklist() print t==t").is_err());
    }
    #[test] fn typed_tasks_limit_and_type() {
        assert_eq!(run("let t=tasklist() repeat 64 { add t \"x\" \"\" } print size(t)").unwrap(),"64");
        assert!(run("let t=tasklist() repeat 65 { add t \"x\" \"\" }").is_err());
        assert!(run("let t=tasklist() set t=[]").is_err());
        let input=format!("let t=tasklist() add t \"{}\" \"\"", "x".repeat(257));
        assert!(run(&input).is_err());
    }

    #[test] fn custom_recordset_typed_values_and_cli() {
        let source="let c=recordset(\"name:text\",\"age:int\",\"active:bool\") \
            insert c (\"Ada\",37,true) insert c (\"Lin\",25,false) print size(c) rows c";
        assert_eq!(run(source).unwrap(),"2\n1 | Ada | 37 | true\n2 | Lin | 25 | false");
    }
    #[test] fn schema_validation_deny_duplicate_names_and_unsupported_types() {
        for src in [
            "let c=recordset()",
            "let c=recordset(\"x:text\",\"x:int\")",
            "let c=recordset(\"x:float\")",
            "let c=recordset(\"bad name:text\")",
            "let c=recordset(\"1bad:bool\")",
        ] { assert!(run(src).is_err(),"{src}"); }
    }
    #[test] fn recordset_strict_types_and_quota() {
        for insert in [
            "insert c (\"Ada\",\"37\",true)", "insert c (\"Ada\",37,\"true\")",
            "insert c (77,37,true)", "insert c (\"Ada\",37)",
            "insert c (\"Ada\",37,true,\"extra\")",
        ] {
            let src=format!("let c=recordset(\"name:text\",\"age:int\",\"active:bool\") {insert}");
            assert!(run(&src).is_err(),"{insert}");
        }
        assert_eq!(run("let c=recordset(\"name:text\") repeat 64 { insert c (\"X\") } print size(c)").unwrap(),"64");
        assert!(run("let c=recordset(\"name:text\") repeat 65 { insert c (\"X\") }").is_err());
    }
    #[test] fn record_ids_are_not_reused_and_invalid_types_fail() {
        let mut set=parse_record_schema(&["name:text".into(),"age:int".into()]).unwrap();
        set.insert(vec![Value::Text("A".into()),Value::Int(10)]).unwrap();
        set.insert(vec![Value::Text("B".into()),Value::Int(20)]).unwrap();
        assert_eq!(set.rows.iter().map(|r|r.id).collect::<Vec<_>>(),vec![1,2]);
        set.rows.remove(0);
        set.insert(vec![Value::Text("C".into()),Value::Int(30)]).unwrap();
        assert_eq!(set.rows.iter().map(|r|r.id).collect::<Vec<_>>(),vec![2,3]);
        assert!(set.insert(vec![Value::Text("D".into()),Value::Bool(true)]).is_err());
        assert_eq!(set.next_id,4);
        assert!(raw_record_value(&FieldKind::Int,"01").is_err());
        assert!(raw_record_value(&FieldKind::Bool,"yes").is_err());
        assert!(raw_record_value(&FieldKind::Text,&"x".repeat(257)).is_err());
    }

    #[test] fn first_program() { assert_eq!(run("let x = 10 let y = 20 print x + y").unwrap(), "30"); }
    #[test] fn hello_utf8() { assert_eq!(run("print \"Hello, UNØ!\"").unwrap(), "Hello, UNØ!"); }
    #[test] fn basic_arithmetic() { assert_eq!(run("print 1 + 2 * 3; print (1 + 2) * 3").unwrap(), "7\n9"); }
    #[test] fn integer_division_truncates() { assert_eq!(run("print -7 / 2").unwrap(), "-3"); }
    #[test] fn bool_logic() { assert_eq!(run("print 1 < 2 and not false").unwrap(), "true"); }
    #[test] fn short_circuit() { assert_eq!(run("print true or (1 / 0 == 1)").unwrap(), "true"); }
    #[test] fn if_else() { assert_eq!(run("if false { print 1 } else { print 2 }").unwrap(), "2"); }
    #[test] fn repeat_bounded() { assert_eq!(run("repeat 3 { print 9 }").unwrap(), "9\n9\n9"); }
    #[test] fn variable_update() { assert_eq!(run("let x = 4; set x = x + 2; print x").unwrap(), "6"); }
    #[test] fn unicode_escape() { assert_eq!(run("print \"\\u3042\\uD83C\\uDF38\"").unwrap(), "あ🌸"); }
    #[test] fn ui_is_cli_noop() {
        assert_eq!(run("page \"title\" let x = 0 input x \"Number\" button \"+\" { set x = 1 } text x").unwrap(), "0");
    }
    #[test] fn undefined_variable() { assert!(run("print secret").unwrap_err().contains("Undefined variable")); }
    #[test] fn duplicate_variable() { assert!(run("let x=1 let x=2").unwrap_err().contains("Duplicate variable")); }
    #[test] fn forbid_global_access() { assert!(run("print globalThis").is_err()); }
    #[test] fn forbid_properties() { assert!(parse("print x.constructor").is_err()); }
    #[test] fn forbid_eval() { assert!(parse("print eval(\"1\")").is_err()); }
    #[test] fn missing_expression() { assert!(parse("print").is_err()); }
    #[test] fn malformed_escape() { assert!(parse("print \"\\x\"").is_err()); }
    #[test] fn reject_unpaired_surrogates() { assert!(parse("print \"\\uD800\"").is_err()); }
    #[test] fn divide_by_zero() { assert!(run("print 3/0").unwrap_err().contains("Division by zero")); }
    #[test] fn overflow() { assert!(run("print 9007199254740991 + 1").unwrap_err().contains("overflow")); }
    #[test] fn type_change() { assert!(run("let x=1;set x=\"bad\"").unwrap_err().contains("type change")); }
    #[test] fn bool_condition_only() { assert!(run("if 1 { print 1 }").is_err()); }
    #[test] fn large_repeat() { assert!(run("repeat 1001 { print 1 }").is_err()); }
    #[test] fn step_quota() { assert!(run("repeat 1000 { repeat 1000 { print 1 } }").unwrap_err().contains("quota")); }
    #[test] fn output_quota() {
        let src = format!("repeat 1000 {{ print \"{}\" }}", "x".repeat(100));
        assert!(run(&src).unwrap_err().contains("Output quota"));
    }
    #[test] fn source_quota() {
        assert!(parse(&" ".repeat(MAX_SOURCE_UTF16 + 1)).is_err());
        assert!(parse(&" ".repeat(MAX_SOURCE_BYTES + 1)).is_err());
    }
    #[test] fn unicode_source_byte_length_not_rejected_prematurely() {
        let src = format!("#{}\nprint 1", "あ".repeat(25_000));
        assert!(src.len() > 65_536);
        assert!(utf16_len(&src) < MAX_SOURCE_UTF16);
        assert_eq!(run(&src).unwrap(), "1");
    }
    #[test] fn depth_quota() {
        let src = format!("print {}1{}", "(".repeat(70), ")".repeat(70));
        assert!(parse(&src).is_err());
    }
    #[test] fn text_comparison_js_utf16_order() {
        assert_eq!(run("print \"🌸\" < \"\\uE000\"").unwrap(), "true");
    }
}
