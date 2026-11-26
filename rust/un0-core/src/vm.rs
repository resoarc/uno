//! Canonical UNØ command-line virtual machine. Parse/AST and lexical rules
//! are maintained independently, while public behavior remains in run.
use std::collections::BTreeMap;
use super::{err, utf16_len, parse, Expr, Statement, Value, UnResult, RecordSet, stdlib,
    parse_record_schema, valid_read_namespace, MAX_STEPS, MAX_SAFE_INTEGER,
    MAX_DEPTH, MAX_STRING_UTF16, MAX_OUTPUT_UTF16, MAX_LIST_ITEM_UTF16,
    MAX_LIST, MAX_REPEAT};

pub(super) struct Vm {
    pub(super) vars: BTreeMap<String, Value>,
    pub(super) functions: BTreeMap<String, crate::FunctionDef>,
    pub(super) steps: usize,
    pub(super) output_len: usize,
    output: Vec<String>,
    pub(super) read_capabilities: BTreeMap<String,RecordSet>,
    pub(super) query_aggregates: bool,
    pub(super) insert_intents: Vec<crate::server::InsertIntent>,
    pub(super) update_intents: Vec<crate::server::UpdateIntent>,
    pub(super) delete_intents: Vec<crate::server::DeleteIntent>,
}
impl Vm {
    pub(super) fn new() -> Self {
        Self { vars: BTreeMap::new(), functions:BTreeMap::new(), steps: 0, output_len: 0, output: Vec::new(), read_capabilities:BTreeMap::new(), query_aggregates:false, insert_intents:Vec::new(), update_intents:Vec::new(), delete_intents:Vec::new() }
    }
    pub(super) fn install_functions(&mut self, body:&[Statement]) {
        for stmt in body {
            if let Statement::Function(f)=stmt {self.functions.insert(f.name.clone(),f.clone());}
        }
    }
    pub(super) fn tick(&mut self) -> UnResult<()> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > MAX_STEPS { return err("Execution step quota exceeded"); }
        Ok(())
    }
    fn checked_integer(x: i128) -> UnResult<Value> {
        if x.abs() > MAX_SAFE_INTEGER { return err("Integer overflow or invalid integer"); }
        Ok(Value::Int(x as i64))
    }
    pub(super) fn value(&mut self, e: &Expr, depth: usize) -> UnResult<Value> {
        self.tick()?;
        if depth > MAX_DEPTH { return err("Expression depth quota exceeded"); }
        match e {
            Expr::Literal(v) => Ok(v.clone()),
            Expr::EmptyList => Ok(Value::List(Vec::new())),
            Expr::TaskList => Ok(Value::Tasks(Vec::new())),
            Expr::RecordSchema(defs) => Ok(Value::Records(parse_record_schema(defs)?)),
            Expr::RecordsRead(namespace) => {
                if !valid_read_namespace(namespace) {return err("records.read capability denied");}
                self.read_capabilities.get(namespace).cloned()
                    .map(Value::ReadonlyRecords)
                    .ok_or_else(||"records.read capability denied".into())
            },
            Expr::Aggregate(op,name,field)=>{
                if !self.query_aggregates{return err("Aggregate requires native query capability");}
                let Some(Value::ReadonlyRecords(result))=self.vars.get(name) else{return err("Aggregate requires query result");};
                let rows=result.rows.len();
                let value=crate::query::aggregate(op,result,field)?;
                for _ in 0..rows{self.tick()?;}
                Ok(value)
            },
            Expr::Size(arg) => {
                match self.value(arg, depth + 1)? {
                    Value::List(items) => Ok(Value::Int(items.len() as i64)),
                    Value::Tasks(items) => Ok(Value::Int(items.len() as i64)),
                    Value::Records(records) => Ok(Value::Int(records.rows.len() as i64)),
                    Value::ReadonlyRecords(records) => Ok(Value::Int(records.rows.len() as i64)),
                    _ => err("size requires list"),
                }
            },
            Expr::RowField(name,field)=>self.vars.get(&format!("#row:{name}:{field}")).cloned().ok_or("Row field capability denied".into()),
            Expr::Var(k) => self.vars.get(k).cloned().ok_or_else(|| format!("Undefined variable: {k}")),
            Expr::Call(name,args) => {
                let f=self.functions.get(name).cloned().ok_or("Unknown function")?;
                if args.len()!=f.params.len(){return err("Function argument count mismatch");}
                let mut locals=BTreeMap::new();
                for ((param,kind),arg) in f.params.iter().zip(args) {
                    let value=self.value(arg,depth+1)?;
                    kind.check(&value)?;
                    locals.insert(param.clone(),value);
                }
                let caller=std::mem::replace(&mut self.vars,locals);
                let result=crate::functions::execute(self,&f.body,depth+1);
                let result=result.and_then(|value|value.ok_or("Function returned no value".into()));
                self.vars=caller;
                let result=result?;
                f.result.check(&result)?;
                Ok(result)
            }
            Expr::Unary(op, a) => {
                let val = self.value(a, depth + 1)?;
                match (op.as_str(), val) {
                    ("-", Value::Int(n)) => Self::checked_integer(-(n as i128)),
                    ("not", Value::Bool(v)) => Ok(Value::Bool(!v)),
                    ("-", _) => err("Unary minus requires integer"),
                    ("not", _) => err("not requires boolean"),
                    _ => err("Unknown unary operator"),
                }
            }
            Expr::Binary(op, a, b) => {
                let left = self.value(a, depth + 1)?;
                // Short circuit evaluation is part of the language semantics.
                match (&left, op.as_str()) {
                    (Value::Bool(false), "and") => return Ok(Value::Bool(false)),
                    (Value::Bool(true), "or") => return Ok(Value::Bool(true)),
                    (_, "and" | "or") if !matches!(left, Value::Bool(_)) => {
                        return err("Logic requires boolean");
                    }
                    _ => {}
                }
                let right = self.value(b, depth + 1)?;
                if left.kind() != right.kind() { return err("Type mismatch"); }
                if matches!(left, Value::List(_) | Value::Tasks(_) | Value::Records(_) | Value::ReadonlyRecords(_)) || matches!(right, Value::List(_) | Value::Tasks(_) | Value::Records(_) | Value::ReadonlyRecords(_)) {
                    return err("List comparison is not supported");
                }
                match (op.as_str(), left, right) {
                    ("and", Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a && b)),
                    ("or", Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a || b)),
                    ("==", a, b) => Ok(Value::Bool(a == b)),
                    ("!=", a, b) => Ok(Value::Bool(a != b)),
                    (o @ ("<" | "<=" | ">" | ">="), Value::Int(a), Value::Int(b)) => {
                        Ok(Value::Bool(compare(o, a.cmp(&b))))
                    }
                    (o @ ("<" | "<=" | ">" | ">="), Value::Text(a), Value::Text(b)) => {
                        // JS compares UTF-16 code units, not Unicode scalar values.
                        Ok(Value::Bool(compare(o, a.encode_utf16().cmp(b.encode_utf16()))))
                    }
                    ("<" | "<=" | ">" | ">=", _, _) => err("Comparison requires integers or strings"),
                    ("+", Value::Text(mut a), Value::Text(b)) => {
                        a.push_str(&b);
                        if utf16_len(&a) > MAX_STRING_UTF16 { return err("String length quota exceeded"); }
                        Ok(Value::Text(a))
                    }
                    ("+", Value::Int(a), Value::Int(b)) => Self::checked_integer(a as i128 + b as i128),
                    ("-", Value::Int(a), Value::Int(b)) => Self::checked_integer(a as i128 - b as i128),
                    ("*", Value::Int(a), Value::Int(b)) => Self::checked_integer(a as i128 * b as i128),
                    ("/", Value::Int(_), Value::Int(0)) => err("Division by zero"),
                    ("/", Value::Int(a), Value::Int(b)) => Self::checked_integer(a as i128 / b as i128),
                    ("+" | "-" | "*" | "/", _, _) => err("Arithmetic requires integers"),
                    _ => err("Invalid operator"),
                }
            }
        }
    }
    fn execute(&mut self, body: &[Statement], depth: usize) -> UnResult<()> {
        if depth > MAX_DEPTH { return err("Statement nesting limit exceeded"); }
        for statement in body {
            self.tick()?;
            match statement {
                Statement::Function(_) => {},
                Statement::Let(name, declared, e) => {
                    if self.vars.contains_key(name) { return err(format!("Duplicate variable: {name}")); }
                    let result = self.value(e, 0)?;
                    if let Some(kind) = declared { kind.check(&result)?; }
                    self.vars.insert(name.clone(), result);
                }
                Statement::Set(name, e) => {
                    let old = self.vars.get(name).cloned().ok_or_else(|| format!("Undefined variable: {name}"))?;
                    if matches!(old,Value::ReadonlyRecords(_)) {return err("Read-only recordset cannot be replaced");}
                    let old_kind = old.kind();
                    let new_value = self.value(e, 0)?;
                    if old_kind != new_value.kind() { return err("Variable type change prohibited"); }
                    if let (Value::Records(a), Value::Records(b))=(&old,&new_value) {
                        if a.fields!=b.fields {return err("Record schema change prohibited");}
                    }
                    self.vars.insert(name.clone(), new_value);
                }
                Statement::Print(e) | Statement::Text(e) => {
                    let value = self.value(e, 0)?;
                    if matches!(value, Value::ReadonlyRecords(_)) { return err("Record collections cannot be printed directly; use rows"); }
                    if matches!(value, Value::Records(_)) { return err("Record collections cannot be printed directly; use rows"); }
                    if matches!(value, Value::Tasks(_)) { return err("Task records cannot be printed directly; use cards"); }
                    if matches!(value, Value::List(_)) { return err("List cannot be printed directly; use items"); }
                    let printed = value.printed();
                    self.output_len += utf16_len(&printed);
                    if self.output_len > MAX_OUTPUT_UTF16 { return err("Output quota exceeded"); }
                    self.output.push(printed);
                }
                Statement::Insert(name,exprs) => {
                    let mut values=Vec::new();
                    for expr in exprs {values.push(self.value(expr,0)?);}
                    match self.vars.get_mut(name) {
                        Some(Value::Records(collection)) => collection.insert(values)?,
                        _=>return err("Recordset variable required"),
                    }
                }
                Statement::Rows(name) => match self.vars.get(name) {
                    Some(Value::Records(collection)) | Some(Value::ReadonlyRecords(collection)) => {
                        for row in &collection.rows {
                            let result=stdlib::formatted_record(row);
                            self.output_len=self.output_len.saturating_add(utf16_len(&result));
                            if self.output_len>MAX_OUTPUT_UTF16{return err("Output quota exceeded");}
                            self.output.push(result);
                        }
                    }
                    _=>return err("Recordset variable required"),
                },
                Statement::Add(name, title, note) => {
                    let title=stdlib::checked_task_title(self.value(title,0)?)?;
                    let note=stdlib::checked_task_note(self.value(note,0)?)?;
                    match self.vars.get_mut(name){
                        Some(Value::Tasks(items))=>stdlib::append_task(items,title,note)?,
                        _=>return err("Task list variable required"),
                    }
                }
                Statement::Cards(name) => match self.vars.get(name) {
                    Some(Value::Tasks(items)) => {
                        for item in items {
                            let line = stdlib::formatted_task(item);
                            self.output_len = self.output_len.saturating_add(utf16_len(&line));
                            if self.output_len > MAX_OUTPUT_UTF16 { return err("Output quota exceeded"); }
                            self.output.push(line);
                        }
                    }
                    _ => return err("Task list variable required"),
                },
                Statement::Push(name, expr) => {
                    let value = self.value(expr, 0)?;
                    let text = match value {
                        Value::Text(t) if utf16_len(&t) <= MAX_LIST_ITEM_UTF16 => t,
                        _ => return err("List item must be text up to 256 characters"),
                    };
                    match self.vars.get_mut(name) {
                        Some(Value::List(items)) if items.len() < MAX_LIST => items.push(text),
                        Some(Value::List(_)) => return err("List item limit exceeded"),
                        _ => return err(format!("List variable required: {name}")),
                    }
                }
                Statement::Pop(name) => match self.vars.get_mut(name) {
                    Some(Value::List(items)) if !items.is_empty() => { items.pop(); }
                    Some(Value::List(_)) => return err("Cannot pop empty list"),
                    _ => return err(format!("List variable required: {name}")),
                },
                Statement::Items(name) => match self.vars.get(name) {
                    Some(Value::List(items)) => {
                        for item in items {
                            self.output_len = self.output_len.saturating_add(utf16_len(item));
                            if self.output_len > MAX_OUTPUT_UTF16 { return err("Output quota exceeded"); }
                            self.output.push(item.clone());
                        }
                    }
                    _ => return err(format!("List variable required: {name}")),
                },
                Statement::Page(_) | Statement::Input(_, _) | Statement::Button(_, _) => {
                    // Matches UNØ JS CLI run: browser declarative UI and event
                    // handlers have no side effects in the CLI interpreter.
                }
                Statement::Transaction(_) | Statement::DeleteNamed(_,_,_) | Statement::UpdateNamed(_,_,_,_,_,_) | Statement::InsertNamed(_,_) | Statement::For(_,_,_) | Statement::Select(_,_) | Statement::Table(_,_,_) | Statement::Dos(_,_) | Statement::Crud(_) | Statement::Route(_) |
                Statement::Template(_) | Statement::Search(_,_) | Statement::On(_,_) |
                Statement::Require(_,_) | Statement::Respond(_) | Statement::Permit(_,_) | Statement::Index(_,_) => {
                    return err("Server-side UNØ declarations require a trusted server runtime");
                }
                Statement::If(cond, yes, no) => match self.value(cond, 0)? {
                    Value::Bool(true) => self.execute(yes, depth + 1)?,
                    Value::Bool(false) => self.execute(no, depth + 1)?,
                    _ => return err("if requires boolean"),
                }
                Statement::Repeat(count, body) => {
                    let n = match self.value(count, 0)? {
                        Value::Int(n) if (0..=MAX_REPEAT).contains(&n) => n,
                        _ => return err("Repeat count out of range"),
                    };
                    for _ in 0..n { self.execute(body, depth + 1)?; }
                }
            }
        }
        Ok(())
    }
}
fn compare(op: &str, order: std::cmp::Ordering) -> bool {
    use std::cmp::Ordering::*;
    match op {
        "<" => order == Less,
        "<=" => order != Greater,
        ">" => order == Greater,
        ">=" => order != Less,
        _ => false,
    }
}
pub fn run(source: &str) -> UnResult<String> {
    let ast = parse(source)?;
    let mut vm = Vm::new();
    vm.install_functions(&ast);
    vm.execute(&ast, 0)?;
    Ok(vm.output.join("\n"))
}
