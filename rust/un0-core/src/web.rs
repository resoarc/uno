//! Browser-side UNØ program state and declarative view plan.
//! Rust owns parsing, evaluation, variables, events and quotas.
//! The JavaScript host is a minimal DOM adapter and cannot run UNØ as JS.
use super::{parse, raw_record_value, FieldDef, GenericRecord, Expr, MAX_DEPTH, MAX_LIST, MAX_LIST_ITEM_UTF16, MAX_OUTPUT_UTF16, MAX_REPEAT, Statement, UnResult, Value, Vm};
use std::collections::BTreeMap;

const MAX_NODES: usize = 1024;
const INPUT_LIMIT: usize = 256;
const LABEL_LIMIT: usize = 128;

fn utf16_len(value: &str) -> usize { value.encode_utf16().count() }
fn error<T>(message: impl Into<String>) -> UnResult<T> { Err(message.into()) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiNode {
    Page(String),
    Text(String),
    Button { id: usize, label: String },
    Input { id: usize, label: String, value: String },
    Items(Vec<String>),
    TaskRow { id: usize, title: String, note: String, done: bool },
    Records { id: usize, fields: Vec<FieldDef>, draft: Vec<String>, rows: Vec<GenericRecord> },
    ReadonlyRows { fields: Vec<FieldDef>, rows: Vec<GenericRecord> },
}

pub(crate) fn escaped_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub struct BrowserSession {
    source: Vec<Statement>,
    vm: Vm,
    nodes: Vec<UiNode>,
    button_actions: Vec<Vec<Statement>>,
    input_names: Vec<String>,
    record_bindings: Vec<(String, usize)>,
    generic_bindings: Vec<String>,
    drafts: BTreeMap<String,Vec<String>>,
}
impl BrowserSession {
    pub fn new(source: &str) -> UnResult<Self> {
        Self::new_with_grant(source,None)
    }
    pub fn new_with_grant(source:&str,grant:Option<(&str,super::RecordSet)>)->UnResult<Self>{
        let statements = parse(source)?;
        let mut vm=Vm::new();
        vm.install_functions(&statements);
        if let Some((namespace,snapshot))=grant {
            if !super::valid_read_namespace(namespace) { return error("records.read capability denied"); }
            // Caller is trusted Host/Wasm bridge: schema and values have already been
            // validated by ReadonlyPlan before crossing this boundary.
            vm.read_capabilities.insert(namespace.to_string(),snapshot);
        }
        let mut session = Self {
            source: statements,
            vm,
            nodes: Vec::new(),
            button_actions: Vec::new(),
            input_names: Vec::new(),
            record_bindings: Vec::new(),
            generic_bindings: Vec::new(),
            drafts: BTreeMap::new(),
        };
        session.render()?;
        Ok(session)
    }
    fn tick(&mut self) -> UnResult<()> { self.vm.tick() }
    fn add_node(&mut self, node: UiNode) -> UnResult<()> {
        if self.nodes.len() >= MAX_NODES { return error("View node quota exceeded"); }
        let additional = match &node {
            UiNode::Page(s) | UiNode::Text(s) => utf16_len(s),
            UiNode::Button { label, .. } => utf16_len(label),
            UiNode::Input { label, value, .. } => utf16_len(label) + utf16_len(value),
            UiNode::Items(items) => items.iter().map(|s| utf16_len(s)).sum(),
            UiNode::TaskRow { title, note, .. } => utf16_len(title) + utf16_len(note),
            UiNode::ReadonlyRows {fields,rows} => fields.iter().map(|f|f.name.len()).sum::<usize>() +
                rows.iter().flat_map(|r|r.values.iter()).map(|v|utf16_len(&v.printed())).sum::<usize>(),
            UiNode::Records { fields,draft,rows,.. } => fields.iter().map(|f| f.name.len()).sum::<usize>() +
                draft.iter().map(|s|utf16_len(s)).sum::<usize>() +
                rows.iter().flat_map(|r|r.values.iter()).map(|v|utf16_len(&v.printed())).sum::<usize>(),
        };
        self.vm.output_len = self.vm.output_len.saturating_add(additional);
        if self.vm.output_len > MAX_OUTPUT_UTF16 {
            return error("Output quota exceeded");
        }
        self.nodes.push(node);
        Ok(())
    }
    fn expression(&mut self, expr: &Expr) -> UnResult<Value> { self.vm.value(expr, 0) }
    fn render_statements(&mut self, stmts: &[Statement], depth: usize) -> UnResult<()> {
        if depth > MAX_DEPTH { return error("Statement nesting limit exceeded"); }
        for stmt in stmts {
            self.tick()?;
            match stmt {
                Statement::Function(_) => {},
                Statement::Let(name, declared, expr) => {
                    // Initial declarations occur only once, preserving input and
                    // event changes across rerenders, matching the JS web runtime.
                    if let Some(value) = self.vm.vars.get(name) {
                        if let Some(kind) = declared { kind.check(value)?; }
                    } else {
                        let value = self.expression(expr)?;
                        if let Some(kind) = declared { kind.check(&value)?; }
                        self.vm.vars.insert(name.clone(), value);
                    }
                }
                Statement::Set(_, _) | Statement::Push(_, _) | Statement::Pop(_) | Statement::Add(_, _, _) | Statement::Insert(_, _) => {
                    return error("Mutations are only permitted inside an event");
                }
                Statement::Rows(name) => {
                    if let Some(Value::ReadonlyRecords(collection))=self.vm.vars.get(name) {
                        self.add_node(UiNode::ReadonlyRows {
                            fields:collection.fields.clone(),rows:collection.rows.clone()
                        })?;
                        continue;
                    }
                    let collection=match self.vm.vars.get(name) {
                        Some(Value::Records(set))=>set.clone(),
                        _=>return error("Recordset variable required"),
                    };
                    let id=self.generic_bindings.len();
                    self.generic_bindings.push(name.clone());
                    let draft=self.drafts.entry(name.clone()).or_insert_with(||
                        collection.fields.iter().map(|f| match f.kind {
                            super::FieldKind::Text => "".to_string(),
                            super::FieldKind::Int => "0".to_string(),
                            super::FieldKind::Bool => "false".to_string(),
                        }).collect()).clone();
                    self.add_node(UiNode::Records {id, fields:collection.fields, draft, rows:collection.rows})?;
                }
                Statement::Cards(name) => {
                    let items = match self.vm.vars.get(name) {
                        Some(Value::Tasks(items)) => items.clone(),
                        _ => return error("Task list variable required"),
                    };
                    for (index, item) in items.iter().enumerate() {
                        self.tick()?;
                        let id = self.record_bindings.len();
                        self.record_bindings.push((name.clone(), index));
                        self.add_node(UiNode::TaskRow { id, title: item.title.clone(), note: item.note.clone(), done: item.done })?;
                    }
                }
                Statement::Items(name) => {
                    match self.vm.vars.get(name) {
                        Some(Value::List(items)) => self.add_node(UiNode::Items(items.clone()))?,
                        _ => return error(format!("List variable required: {name}")),
                    }
                }
                Statement::Print(expr) | Statement::Text(expr) => {
                    let value = self.expression(expr)?;
                    if matches!(value, Value::List(_) | Value::Tasks(_) | Value::Records(_)) { return error("Record collection cannot be printed directly"); }
                    let text = value.printed();
                    self.add_node(UiNode::Text(text))?;
                }
                Statement::Page(expr) => {
                    let value = self.expression(expr)?;
                    if let Value::Text(text) = value {
                        self.add_node(UiNode::Page(text))?;
                    } else { return error("page requires string"); }
                }
                Statement::Input(name, label_expr) => {
                    let value = self.vm.vars.get(name)
                        .ok_or_else(|| format!("Undefined input variable: {name}"))?
                        .clone();
                    let value = if let Value::Text(value) = value { value }
                        else { return error("Input must be text"); };
                    if utf16_len(&value) > INPUT_LIMIT { return error("Input exceeds 256 UTF-16 code units"); }
                    let label = self.expression(label_expr)?;
                    let label = if let Value::Text(label) = label { label }
                        else { return error("Input label must be text"); };
                    if utf16_len(&label) > LABEL_LIMIT { return error("Input label too long"); }
                    let id = self.input_names.len();
                    self.input_names.push(name.clone());
                    self.add_node(UiNode::Input { id, label, value })?;
                }
                Statement::Button(label_expr, body) => {
                    let label = self.expression(label_expr)?;
                    let label = if let Value::Text(label) = label { label }
                        else { return error("button label requires string"); };
                    let id = self.button_actions.len();
                    self.button_actions.push(body.clone());
                    self.add_node(UiNode::Button { id, label })?;
                }
                Statement::Transaction(_) | Statement::DeleteNamed(_,_,_) | Statement::UpdateNamed(_,_,_,_,_,_) | Statement::InsertNamed(_,_) | Statement::For(_,_,_) | Statement::Select(_,_) | Statement::Table(_,_,_) | Statement::Dos(_,_) | Statement::Crud(_) | Statement::Route(_) |
                Statement::Template(_) | Statement::Search(_,_) | Statement::On(_,_) |
                Statement::Require(_,_) | Statement::Respond(_) | Statement::Permit(_,_) | Statement::Index(_,_) => {
                    return error("Server-side UNØ declarations are forbidden in the browser VM");
                }
                Statement::If(cond, yes, no) => {
                    match self.expression(cond)? {
                        Value::Bool(true) => self.render_statements(yes, depth + 1)?,
                        Value::Bool(false) => self.render_statements(no, depth + 1)?,
                        _ => return error("if requires boolean"),
                    }
                }
                Statement::Repeat(expr, body) => {
                    match self.expression(expr)? {
                        Value::Int(n) if (0..=MAX_REPEAT).contains(&n) => {
                            for _ in 0..n { self.render_statements(body, depth + 1)?; }
                        }
                        _ => return error("Repeat count out of range"),
                    }
                }
            }
        }
        Ok(())
    }
    fn execute_event(&mut self, body: &[Statement], depth: usize) -> UnResult<()> {
        if depth > MAX_DEPTH { return error("Statement nesting limit exceeded"); }
        for stmt in body {
            self.tick()?;
            match stmt {
                Statement::Set(name, expr) => {
                    let old = self.vm.vars.get(name)
                        .ok_or_else(|| format!("Undefined variable: {name}"))?
                        .clone();
                    let updated = self.expression(expr)?;
                    if matches!(old,Value::ReadonlyRecords(_)) {
                        return error("Read-only recordset cannot be replaced");
                    }
                    if old.kind() != updated.kind() {
                        return error("Variable type change prohibited");
                    }
                    if let (Value::Records(a),Value::Records(b))=(&old,&updated) {
                        if a.fields!=b.fields {return error("Record schema change prohibited");}
                    }
                    self.vm.vars.insert(name.clone(), updated);
                }
                Statement::Insert(name,expressions) => {
                    let mut values=Vec::new();
                    for expr in expressions {values.push(self.expression(expr)?);}
                    match self.vm.vars.get_mut(name) {
                        Some(Value::Records(records))=>records.insert(values)?,
                        _=>return error("Recordset variable required"),
                    }
                }
                Statement::Add(name, title, note) => {
                    let title = match self.expression(title)? {
                        Value::Text(s) if !s.is_empty() && utf16_len(&s) <= MAX_LIST_ITEM_UTF16 => s,
                        _ => return error("Task title required, at most 256 characters"),
                    };
                    let note = match self.expression(note)? {
                        Value::Text(s) if utf16_len(&s) <= MAX_LIST_ITEM_UTF16 => s,
                        _ => return error("Task note must be text up to 256 characters"),
                    };
                    match self.vm.vars.get_mut(name) {
                        Some(Value::Tasks(records)) if records.len() < MAX_LIST => records.push(super::TaskRecord { title, note, done: false }),
                        Some(Value::Tasks(_)) => return error("Task limit exceeded"),
                        _ => return error("Task list variable required"),
                    }
                }
                Statement::Push(name, expr) => {
                    let item = match self.expression(expr)? {
                        Value::Text(text) if utf16_len(&text) <= MAX_LIST_ITEM_UTF16 => text,
                        _ => return error("List item must be text up to 256 characters"),
                    };
                    match self.vm.vars.get_mut(name) {
                        Some(Value::List(items)) if items.len() < MAX_LIST => items.push(item),
                        Some(Value::List(_)) => return error("List item limit exceeded"),
                        _ => return error(format!("List variable required: {name}")),
                    }
                }
                Statement::Pop(name) => match self.vm.vars.get_mut(name) {
                    Some(Value::List(items)) if !items.is_empty() => { items.pop(); }
                    Some(Value::List(_)) => return error("Cannot pop empty list"),
                    _ => return error(format!("List variable required: {name}")),
                },
                Statement::If(cond, yes, no) => {
                    match self.expression(cond)? {
                        Value::Bool(true) => self.execute_event(yes, depth + 1)?,
                        Value::Bool(false) => self.execute_event(no, depth + 1)?,
                        _ => return error("if requires boolean"),
                    }
                }
                Statement::Repeat(expr, body) => {
                    match self.expression(expr)? {
                        Value::Int(n) if (0..=MAX_REPEAT).contains(&n) => {
                            for _ in 0..n { self.execute_event(body, depth + 1)?; }
                        }
                        _ => return error("Repeat count out of range"),
                    }
                }
                _ => return error("Only set, push, pop, add, insert, if, repeat permitted in click handler"),
            }
        }
        Ok(())
    }
    /// Rebuild a deterministic declarative view. No file, network or DOM access.
    pub fn render(&mut self) -> UnResult<&[UiNode]> {
        self.vm.steps = 0;
        self.vm.output_len = 0;
        self.nodes.clear();
        self.button_actions.clear();
        self.input_names.clear();
        self.record_bindings.clear();
        self.generic_bindings.clear();
        let program = self.source.clone();
        self.render_statements(&program, 0)?;
        Ok(&self.nodes)
    }
    pub fn click(&mut self, button_id: usize) -> UnResult<()> {
        let body = self.button_actions.get(button_id)
            .ok_or_else(|| "Unknown button ID".to_string())?
            .clone();
        let old_vars = self.vm.vars.clone();
        self.vm.steps = 0;
        self.vm.output_len = 0;
        if let Err(err) = self.execute_event(&body, 0).and_then(|_| self.render().map(|_| ())) {
            self.vm.vars = old_vars;
            let _ = self.render();
            return Err(err);
        }
        Ok(())
    }
    pub fn change_input(&mut self, input_id: usize, value: &str) -> UnResult<()> {
        if utf16_len(value) > INPUT_LIMIT { return error("Input exceeds 256 UTF-16 code units"); }
        let name = self.input_names.get(input_id)
            .ok_or_else(|| "Unknown input ID".to_string())?
            .clone();
        let old_vars: BTreeMap<String, Value> = self.vm.vars.clone();
        let old = self.vm.vars.get(&name)
            .ok_or_else(|| "Undefined input variable".to_string())?;
        if !matches!(old, Value::Text(_)) { return error("Input must be text"); }
        self.vm.vars.insert(name, Value::Text(value.to_string()));
        if let Err(err) = self.render().map(|_| ()) {
            self.vm.vars = old_vars;
            let _ = self.render();
            return Err(err);
        }
        Ok(())
    }
    /// Task actions always refer to a currently visible row, never arbitrary memory.
    pub fn record_action(&mut self, row_id: usize, action: u32) -> UnResult<()> {
        let (name,index) = self.record_bindings.get(row_id)
            .ok_or_else(|| "Unknown task row".to_string())?.clone();
        let before = self.vm.vars.clone();
        match self.vm.vars.get_mut(&name) {
            Some(Value::Tasks(tasks)) if index < tasks.len() => {
                match action {
                    0 => tasks[index].done = !tasks[index].done,
                    1 => { tasks.remove(index); }
                    _ => return error("Unknown task action"),
                }
            }
            _ => return error("Task row unavailable"),
        }
        if let Err(e) = self.render().map(|_| ()) {
            self.vm.vars = before;
            let _ = self.render();
            return Err(e);
        }
        Ok(())
    }
    /// Edit one typed field. Field 0 is nonempty title; field 1 is optional note.
    pub fn record_edit(&mut self, row_id: usize, field: u32, value: &str) -> UnResult<()> {
        if utf16_len(value) > MAX_LIST_ITEM_UTF16 { return error("Task field exceeds 256 characters"); }
        if field == 0 && value.is_empty() { return error("Task title required"); }
        if field > 1 { return error("Unknown task field"); }
        let (name,index) = self.record_bindings.get(row_id)
            .ok_or_else(|| "Unknown task row".to_string())?.clone();
        let before = self.vm.vars.clone();
        match self.vm.vars.get_mut(&name) {
            Some(Value::Tasks(tasks)) if index < tasks.len() => {
                if field == 0 { tasks[index].title = value.to_string(); }
                else { tasks[index].note = value.to_string(); }
            }
            _ => return error("Task row unavailable"),
        }
        if let Err(e) = self.render().map(|_| ()) {
            self.vm.vars = before;
            let _ = self.render();
            return Err(e);
        }
        Ok(())
    }
    fn generic_name(&self, id: usize) -> UnResult<String> {
        self.generic_bindings.get(id).cloned().ok_or_else(||"Unknown collection ID".to_string())
    }
    fn generic_field_kind(&self,name:&str,field:usize)->UnResult<super::FieldKind> {
        match self.vm.vars.get(name) {
            Some(Value::Records(set)) => set.fields.get(field).map(|def|def.kind.clone()).ok_or_else(||"Unknown record field".to_string()),
            _ => error("Recordset variable required"),
        }
    }
    fn draft_defaults(fields:&[FieldDef])->Vec<String> {
        fields.iter().map(|f| match f.kind {
            super::FieldKind::Text => "".into(),
            super::FieldKind::Int => "0".into(),
            super::FieldKind::Bool => "false".into(),
        }).collect()
    }
    pub fn generic_draft_edit(&mut self, collection:usize,field:usize,raw:&str)->UnResult<()> {
        let name=self.generic_name(collection)?;
        let kind=self.generic_field_kind(&name,field)?;
        raw_record_value(&kind,raw)?;
        let drafts_before=self.drafts.clone();
        let draft=self.drafts.get_mut(&name).ok_or_else(||"Unknown record draft".to_string())?;
        let dest=draft.get_mut(field).ok_or("Unknown record field")?;
        *dest=raw.to_string();
        if let Err(e)=self.render().map(|_|()) {
            self.drafts=drafts_before;
            let _=self.render();
            return Err(e);
        }
        Ok(())
    }
    pub fn generic_create(&mut self,collection:usize)->UnResult<()> {
        let name=self.generic_name(collection)?;
        let before=self.vm.vars.clone();
        let old_drafts=self.drafts.clone();
        let draft=self.drafts.get(&name).cloned().ok_or("Unknown record draft")?;
        let field_defs=match self.vm.vars.get(&name) {
            Some(Value::Records(set))=>set.fields.clone(),
            _=>return error("Recordset variable required"),
        };
        if field_defs.len()!=draft.len() { return error("Record field count mismatch"); }
        let mut values=Vec::new();
        for (f,raw) in field_defs.iter().zip(&draft) {
            values.push(raw_record_value(&f.kind,raw)?);
        }
        match self.vm.vars.get_mut(&name) {
            Some(Value::Records(set))=>set.insert(values)?,
            _=>return error("Recordset variable required"),
        }
        self.drafts.insert(name,Self::draft_defaults(&field_defs));
        if let Err(e)=self.render().map(|_|()) {
            self.vm.vars=before;
            self.drafts=old_drafts;
            let _=self.render();
            return Err(e);
        }
        Ok(())
    }
    pub fn generic_record_edit(&mut self,collection:usize,id:u32,field:usize,raw:&str)->UnResult<()> {
        let name=self.generic_name(collection)?;
        let kind=self.generic_field_kind(&name,field)?;
        let value=raw_record_value(&kind,raw)?;
        let before=self.vm.vars.clone();
        match self.vm.vars.get_mut(&name) {
            Some(Value::Records(set))=>{
                let row=set.rows.iter_mut().find(|row|row.id==id).ok_or("Unknown record ID")?;
                *row.values.get_mut(field).ok_or("Unknown record field")?=value;
            }
            _=>return error("Recordset variable required"),
        }
        if let Err(e)=self.render().map(|_|()) {
            self.vm.vars=before;
            let _=self.render();
            return Err(e);
        }
        Ok(())
    }
    pub fn generic_record_delete(&mut self,collection:usize,id:u32)->UnResult<()> {
        let name=self.generic_name(collection)?;
        let before=self.vm.vars.clone();
        match self.vm.vars.get_mut(&name) {
            Some(Value::Records(set))=>{
                let index=set.rows.iter().position(|row|row.id==id).ok_or("Unknown record ID")?;
                set.rows.remove(index);
            }
            _=>return error("Recordset variable required"),
        }
        if let Err(e)=self.render().map(|_|()) {
            self.vm.vars=before;
            let _=self.render();
            return Err(e);
        }
        Ok(())
    }
    pub fn nodes(&self) -> &[UiNode] { &self.nodes }
    /// Render plan JSON is data only, not executable JavaScript or raw HTML.
    pub fn view_json(&self) -> UnResult<String> {
        let mut output = String::from("{\"version\":1,\"nodes\":[");
        for (i, node) in self.nodes.iter().enumerate() {
            if i > 0 { output.push(','); }
            match node {
                UiNode::Page(text) => {
                    output.push_str("{\"kind\":\"page\",\"text\":");
                    output.push_str(&escaped_json(text));
                }
                UiNode::Text(text) => {
                    output.push_str("{\"kind\":\"text\",\"text\":");
                    output.push_str(&escaped_json(text));
                }
                UiNode::Button { id, label } => {
                    output.push_str("{\"kind\":\"button\",\"id\":");
                    output.push_str(&id.to_string());
                    output.push_str(",\"text\":");
                    output.push_str(&escaped_json(label));
                }
                UiNode::ReadonlyRows {fields,rows} => {
                    let data=super::readonly::render_readonly_rows(fields,rows)?;
                    output.push_str(&data);
                }
                UiNode::Records {id,fields,draft,rows} => {
                    output.push_str("{\"kind\":\"recordset\",\"id\":");
                    output.push_str(&id.to_string());
                    output.push_str(",\"fields\":[");
                    for (i,f) in fields.iter().enumerate() {
                        if i>0 {output.push(',');}
                        output.push_str("{\"name\":");
                        output.push_str(&escaped_json(&f.name));
                        output.push_str(",\"type\":");
                        output.push_str(&escaped_json(f.kind.as_str()));
                        output.push('}');
                    }
                    output.push_str("],\"draft\":[");
                    for (i,s) in draft.iter().enumerate() {
                        if i>0 {output.push(',');}
                        output.push_str(&escaped_json(s));
                    }
                    output.push_str("],\"rows\":[");
                    for (i,record) in rows.iter().enumerate() {
                        if i>0 {output.push(',');}
                        output.push_str("{\"id\":");
                        output.push_str(&record.id.to_string());
                        output.push_str(",\"values\":[");
                        for (j,value) in record.values.iter().enumerate() {
                            if j>0 {output.push(',');}
                            match value {
                                Value::Text(t)=>output.push_str(&escaped_json(t)),
                                Value::Bool(t)=>output.push_str(if *t {"true"} else {"false"}),
                                Value::Int(n)=>output.push_str(&n.to_string()),
                                _=>return error("Unexpected nested record value"),
                            }
                        }
                        output.push_str("]}");
                    }
                    output.push(']');
                }
                UiNode::TaskRow { id, title, note, done } => {
                    output.push_str("{\"kind\":\"task-row\",\"id\":");
                    output.push_str(&id.to_string());
                    output.push_str(",\"title\":"); output.push_str(&escaped_json(title));
                    output.push_str(",\"note\":"); output.push_str(&escaped_json(note));
                    output.push_str(",\"done\":"); output.push_str(if *done { "true" } else { "false" });
                }
                UiNode::Items(items) => {
                    output.push_str("{\"kind\":\"items\",\"values\":[");
                    for (j, item) in items.iter().enumerate() {
                        if j > 0 { output.push(','); }
                        output.push_str(&escaped_json(item));
                    }
                    output.push(']');
                }
                UiNode::Input { id, label, value } => {
                    output.push_str("{\"kind\":\"input\",\"id\":");
                    output.push_str(&id.to_string());
                    output.push_str(",\"label\":");
                    output.push_str(&escaped_json(label));
                    output.push_str(",\"value\":");
                    output.push_str(&escaped_json(value));
                }
            }
            output.push('}');
            if output.len() > 256 * 1024 { return error("Rendered JSON size limit exceeded"); }
        }
        output.push_str("]}");
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn task_manager_multiple_inputs_list_and_actions() {
        let mut session = BrowserSession::new(include_str!("../../../examples/tasks.un0")).unwrap();
        assert_eq!(session.nodes().iter().filter(|n| matches!(n, UiNode::Input{..})).count(), 2);
        assert_eq!(session.nodes().iter().filter(|n| matches!(n, UiNode::Button{..})).count(), 1);
        session.change_input(0, "Hello 🌸").unwrap();
        session.change_input(1, "<img src=x>").unwrap();
        session.click(0).unwrap();
        let all_items: Vec<_> = session.nodes().iter().filter_map(|n| {
            if let UiNode::Items(items) = n { Some(items.clone()) } else { None }
        }).collect();
        assert_eq!(all_items, vec![vec!["Hello 🌸 ／ <img src=x>".to_string()]]);
        assert_eq!(session.nodes().iter().filter(|n| matches!(n, UiNode::Button{..})).count(), 2);
        assert!(session.view_json().unwrap().contains("<img src=x>"));
        session.click(1).unwrap();
        assert!(session.nodes().iter().any(|n| matches!(n, UiNode::Items(items) if items.is_empty())));
    }
    #[test] fn task_list_rollback_after_failed_push() {
        let mut b = BrowserSession::new(
            "let t=[] button \"Fill\" { repeat 64 { push t \"x\" } } button \"Overflow\" { push t \"y\" } items t"
        ).unwrap();
        b.click(0).unwrap();
        let initial = b.view_json().unwrap();
        assert!(b.click(1).unwrap_err().contains("limit"));
        assert_eq!(b.view_json().unwrap(), initial);
    }
    #[test] fn list_items_are_data_and_escape_json_correctly() {
        let mut b = BrowserSession::new("let t=[] button \"Add\" { push t \"<script>\" } items t").unwrap();
        b.click(0).unwrap();
        assert!(b.nodes().iter().any(|n| matches!(n, UiNode::Items(v) if v==&vec!["<script>".to_string()])));
        assert!(b.view_json().unwrap().contains("\"kind\":\"items\""));
    }

    #[test] fn typed_task_records_support_add_edit_toggle_delete() {
        let mut b = BrowserSession::new(include_str!("../../../examples/records.un0")).unwrap();
        assert_eq!(b.nodes().iter().filter(|n| matches!(n, UiNode::TaskRow {..})).count(),0);
        b.change_input(0,"Task 🌸").unwrap();
        b.change_input(1,"Note").unwrap();
        b.click(0).unwrap();
        let row=b.nodes().iter().find_map(|n| {
            if let UiNode::TaskRow {id,title,note,done}=n {
                Some((*id,title.clone(),note.clone(),*done))
            } else {None}
        }).unwrap();
        assert_eq!(row,(0,"Task 🌸".into(),"Note".into(),false));
        b.record_edit(0,0,"Updated").unwrap();
        b.record_edit(0,1,"<img src=x>").unwrap();
        b.record_action(0,0).unwrap();
        assert!(b.nodes().iter().any(|n| matches!(n,UiNode::TaskRow {title,note,done:true,..} if title=="Updated" && note=="<img src=x>")));
        assert!(b.view_json().unwrap().contains("<img src=x>"));
        b.record_action(0,1).unwrap();
        assert!(!b.nodes().iter().any(|n| matches!(n,UiNode::TaskRow {..})));
        assert!(b.record_action(0,1).is_err());
    }
    #[test] fn typed_record_field_validation_and_rollback() {
        let mut b=BrowserSession::new("let t=tasklist() button \"Add\" { add t \"First\" \"note\" } cards t").unwrap();
        b.click(0).unwrap();
        let previous=b.view_json().unwrap();
        assert!(b.record_edit(0,0,"").is_err());
        assert!(b.record_edit(0,1,&"x".repeat(257)).is_err());
        assert!(b.record_edit(0,2,"name").is_err());
        assert!(b.record_action(0,10).is_err());
        assert_eq!(b.view_json().unwrap(),previous);
    }
    #[test] fn per_record_actions_follow_reindexed_rows() {
        let mut b = BrowserSession::new(
            "let t=tasklist() button \"Add\" { add t \"First\" \"a\" add t \"Second\" \"b\" } cards t"
        ).unwrap();
        b.click(0).unwrap();
        assert_eq!(b.nodes().iter().filter(|n| matches!(n,UiNode::TaskRow{..})).count(),2);
        b.record_action(0,1).unwrap();
        assert!(b.nodes().iter().any(|n| matches!(n, UiNode::TaskRow {id:0,title,..} if title=="Second")));
        b.record_edit(0,1,"updated").unwrap();
        b.record_action(0,0).unwrap();
        assert!(b.nodes().iter().any(|n| matches!(n,UiNode::TaskRow{title,note,done:true,..} if title=="Second" && note=="updated")));
    }

    #[test] fn typed_record_failed_multi_add_rolls_back_all() {
        let mut b=BrowserSession::new(
            "let t=tasklist() button \"Add\" { add t \"Good\" \"ok\" add t 123 \"bad\" } cards t"
        ).unwrap();
        assert!(b.click(0).is_err());
        assert!(b.nodes().iter().all(|n| !matches!(n,UiNode::TaskRow {..})));
    }

    #[test] fn explicit_host_record_grant_is_display_only() {
        let mut data=super::super::parse_record_schema(&["name:text".into(),"active:bool".into()]).unwrap();
        data.insert(vec![Value::Text("Ada 🌸".into()),Value::Bool(true)]).unwrap();
        data.insert(vec![Value::Text("Lin".into()),Value::Bool(false)]).unwrap();
        let source="let c=records.read(\"contacts\") rows c";
        assert!(BrowserSession::new(source).is_err());
        let viewer=BrowserSession::new_with_grant(source,Some(("contacts",data.clone()))).unwrap();
        assert_eq!(viewer.nodes().len(),1);
        assert!(matches!(&viewer.nodes()[0],UiNode::ReadonlyRows{fields,rows}
            if fields.len()==2 && rows.len()==2));
        let json=viewer.view_json().unwrap();
        assert!(json.contains("\"kind\":\"readonly-recordset\""));
        assert!(json.contains("Ada 🌸"));
        assert!(!json.contains("\"draft\""));
        assert!(!json.contains("\"id\":0"));
        assert!(BrowserSession::new_with_grant(
            "let c=records.read(\"private\") rows c",
            Some(("contacts",data.clone()))).is_err());
        assert!(BrowserSession::new_with_grant(
            "let c=records.read(\"contacts\") button \"Edit\" { insert c (\"Oops\",true) } rows c",
            Some(("contacts",data.clone()))).is_ok(), "Source parses but cannot write to read-only collection");
        let mut session=BrowserSession::new_with_grant(source,Some(("contacts",data))).unwrap();
        assert!(session.generic_create(0).is_err());
        assert!(session.generic_record_delete(0,1).is_err());
    }
    #[test] fn host_record_grant_cannot_be_reassigned_or_mutated() {
        let mut data=super::super::parse_record_schema(&["name:text".into()]).unwrap();
        data.insert(vec![Value::Text("safe".into())]).unwrap();
        assert!(BrowserSession::new_with_grant(
            "let x=records.read(\"contacts\") button \"try\" { insert x (\"bad\") } rows x",
            Some(("contacts",data.clone()))).unwrap().click(0).is_err());
        assert!(BrowserSession::new_with_grant(
            "let x=records.read(\"contacts\") button \"try\" { set x=recordset(\"name:text\") } rows x",
            Some(("contacts",data))).unwrap().click(0).is_err());
    }

    #[test] fn generic_schema_form_create_edit_delete_stable_ids() {
        let mut b=BrowserSession::new(include_str!("../../../examples/contacts.un0")).unwrap();
        assert!(b.nodes().iter().any(|n|matches!(n,UiNode::Records{fields,draft,rows,..}
            if fields.len()==3 && draft.len()==3 && rows.is_empty())));
        b.generic_draft_edit(0,0,"Ada 🌸").unwrap();
        b.generic_draft_edit(0,1,"37").unwrap();
        b.generic_draft_edit(0,2,"true").unwrap();
        b.generic_create(0).unwrap();
        let extract=|s:&BrowserSession|->Vec<super::super::GenericRecord>{
            s.nodes().iter().find_map(|n|if let UiNode::Records{rows,..}=n{Some(rows.clone())}else{None}).unwrap()
        };
        assert_eq!(extract(&b)[0].id,1);
        assert_eq!(extract(&b)[0].values,vec![
            Value::Text("Ada 🌸".into()),Value::Int(37),Value::Bool(true)]);
        assert!(b.generic_record_edit(0,1,1,"not-int").is_err());
        assert_eq!(extract(&b)[0].values[1],Value::Int(37));
        b.generic_record_edit(0,1,1,"48").unwrap();
        b.generic_record_delete(0,1).unwrap();
        assert!(extract(&b).is_empty());
        b.generic_draft_edit(0,0,"Lin").unwrap();
        b.generic_create(0).unwrap();
        assert_eq!(extract(&b)[0].id,2);
        assert!(b.generic_record_delete(0,1).is_err());
        assert_eq!(extract(&b)[0].id,2);
    }
    #[test] fn generic_record_rejects_bad_ids_and_field_types() {
        let mut b=BrowserSession::new("let c=recordset(\"name:text\",\"active:bool\") rows c").unwrap();
        assert!(b.generic_draft_edit(0,1,"maybe").is_err());
        assert!(b.generic_draft_edit(0,3,"bogus").is_err());
        assert!(b.generic_draft_edit(10,0,"X").is_err());
        assert!(b.generic_record_edit(0,1,0,"X").is_err());
        assert!(b.generic_record_delete(0,1).is_err());
        b.generic_draft_edit(0,0,"<svg onload=alert(1)>").unwrap();
        b.generic_create(0).unwrap();
        assert!(b.view_json().unwrap().contains("<svg onload=alert(1)>"));
        assert!(b.generic_record_edit(0,1,1,"true").is_ok());
    }

    #[test] fn counter_and_buttons() {
        let mut b = BrowserSession::new(
            "page \"Count\" let count=0 text count button \"+1\" { set count=count+1 } \
             button \"Reset\" { set count=0 }").unwrap();
        assert_eq!(b.nodes()[1], UiNode::Text("0".into()));
        b.click(0).unwrap();
        assert_eq!(b.nodes()[1], UiNode::Text("1".into()));
        b.click(0).unwrap();
        assert_eq!(b.nodes()[1], UiNode::Text("2".into()));
        b.click(1).unwrap();
        assert_eq!(b.nodes()[1], UiNode::Text("0".into()));
    }
    #[test] fn inputs_are_in_memory_only() {
        let mut b = BrowserSession::new(
            "let name=\"\" input name \"Name\" text name").unwrap();
        b.change_input(0, "東京🌸").unwrap();
        assert_eq!(b.nodes()[1], UiNode::Text("東京🌸".into()));
    }
    #[test] fn hostile_input_is_json_escaped() {
        let mut b = BrowserSession::new("let x=\"\" input x \"Label\" text x").unwrap();
        b.change_input(0, "<img src=x onerror=\"bad\">").unwrap();
        assert!(b.view_json().unwrap().contains("<img src=x onerror=\\\"bad\\\">"));
        assert_eq!(b.nodes()[1], UiNode::Text("<img src=x onerror=\"bad\">".into()));
    }
    #[test] fn invalid_input_cannot_modify_state() {
        let mut b = BrowserSession::new("let x=\"ok\" input x \"Label\" text x").unwrap();
        assert!(b.change_input(0, &"x".repeat(257)).is_err());
        assert_eq!(b.nodes()[1], UiNode::Text("ok".into()));
    }
    #[test] fn event_type_change_is_rejected_and_rolled_back() {
        let mut b = BrowserSession::new("let x=1 text x button \"Bad\" { set x=\"bad\" }").unwrap();
        assert!(b.click(0).is_err());
        assert_eq!(b.nodes()[0], UiNode::Text("1".into()));
    }
    #[test] fn forbidden_event_statement_does_not_run() {
        let mut b = BrowserSession::new("let x=1 text x button \"Bad\" { print \"bad\" }").unwrap();
        assert!(b.click(0).is_err());
        assert_eq!(b.nodes()[0], UiNode::Text("1".into()));
    }
    #[test] fn html_is_never_interpreted_by_rust_vm() {
        let b = BrowserSession::new("page \"<script>\" text \"<img src=x>\"").unwrap();
        assert_eq!(b.nodes()[0], UiNode::Page("<script>".into()));
        assert_eq!(b.nodes()[1], UiNode::Text("<img src=x>".into()));
    }
    #[test] fn unbounded_view_is_rejected() {
        assert!(BrowserSession::new("repeat 1000 { text \"a\" text \"b\" }").is_err());
    }
    #[test] fn duplicate_variable_is_not_redeclared_on_render() {
        let mut b = BrowserSession::new("let x=0 text x button \"one\" { set x=1 }").unwrap();
        b.render().unwrap();
        b.click(0).unwrap();
        assert_eq!(b.nodes()[0], UiNode::Text("1".into()));
    }
}
