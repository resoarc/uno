//! UNØ syntax and AST. The exported types stay re-exported at crate root.
use crate::{err, UnResult, Value, MAX_DEPTH, MAX_RECORD_FIELDS};
use crate::lexer::{is_reserved, Lexer, TokKind, Token};
use std::collections::BTreeMap;
use crate::functions::{FunctionDef, FunctionStmt};

#[derive(Clone, Debug)]
pub enum Expr {
    Literal(Value),
    EmptyList,
    TaskList,
    RecordSchema(Vec<String>),
    RecordsRead(String),
    Size(Box<Expr>),
    Var(String), Call(String, Vec<Expr>), Aggregate(String,String,String), RowField(String,String),
    Unary(String, Box<Expr>),
    Binary(String, Box<Expr>, Box<Expr>),
}
/// Optional scalar annotation; it restricts the initializer, not host access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclaredType { Int, Text, Bool }
impl DeclaredType {
    pub(crate) fn check(self, value: &Value) -> UnResult<()> {
        if matches!((self, value),
            (Self::Int, Value::Int(_)) | (Self::Text, Value::Text(_)) | (Self::Bool, Value::Bool(_))) {
            Ok(())
        } else { err("Declared variable type mismatch") }
    }
}
#[derive(Clone, Debug)]
pub enum Statement {
    Function(FunctionDef), Let(String, Option<DeclaredType>, Expr), Set(String, Expr),
    Select(String, crate::Query),
    UpdateNamed(String,String,String,Expr,String,Expr),
    DeleteNamed(String,String,Expr),
    Transaction(Vec<Statement>),
    Push(String, Expr), Pop(String), Items(String),
    Add(String, Expr, Expr), Cards(String),
    Insert(String, Vec<Expr>), InsertNamed(String, Vec<(String,Expr)>), Rows(String),
    Print(Expr), Text(Expr), Page(Expr),
    Input(String, Expr), Button(Expr, Vec<Statement>),
    If(Expr, Vec<Statement>, Vec<Statement>),
    Repeat(Expr, Vec<Statement>),
    For(String,String,Vec<Statement>),
    Dos(String, Expr), Table(String, Expr, Vec<Statement>), Crud(String), Route(String), Template(String),
    Search(String, String), On(String, Vec<Statement>),
    Require(Expr, String), Respond(Expr), Permit(String,String), Index(String,Vec<String>),
}
struct Parser {
    tokens: Vec<Token>,
    index: usize,
    depth: usize, functions: BTreeMap<String, usize>, row_aliases: Vec<String>,
}
impl Parser {
    fn new(tokens: Vec<Token>) -> Self { Self { tokens, index: 0, depth: 0, functions:BTreeMap::new(), row_aliases:Vec::new() } }
    fn cur(&self) -> &Token { &self.tokens[self.index.min(self.tokens.len() - 1)] }
    fn at(&self, value: &str) -> bool {
        matches!(self.cur().kind, TokKind::Name | TokKind::Symbol | TokKind::Eof)
            && self.cur().value == value
    }
    fn take(&mut self) -> Token {
        let out = self.cur().clone();
        self.index = (self.index + 1).min(self.tokens.len() - 1);
        out
    }
    fn error<T>(&self, message: &str) -> UnResult<T> {
        err(format!("{message} at {}:{}", self.cur().line, self.cur().col))
    }
    fn need(&mut self, expected: &str) -> UnResult<()> {
        if !self.at(expected) { return self.error(&format!("Expected {expected}")); }
        self.take(); Ok(())
    }
    fn identifier(&mut self) -> UnResult<String> {
        if self.cur().kind != TokKind::Name || is_reserved(&self.cur().value) {
            return self.error("Expected identifier");
        }
        Ok(self.take().value)
    }
    fn scalar_type(&mut self) -> UnResult<DeclaredType> {
        if self.cur().kind != TokKind::Name { return self.error("Expected scalar type"); }
        let kind = match self.cur().value.as_str() {
            "int" => DeclaredType::Int, "text" => DeclaredType::Text, "bool" => DeclaredType::Bool,
            _ => return self.error("Unknown scalar type"),
        };
        self.take(); Ok(kind)
    }
    fn precedence(op: &str) -> Option<u8> {
        match op {
            "or" => Some(1), "and" => Some(2),
            "==" | "!=" => Some(3),
            "<" | "<=" | ">" | ">=" => Some(4),
            "+" | "-" => Some(5), "*" | "/" => Some(6),
            _ => None,
        }
    }
    fn with_depth<T>(&mut self, action: impl FnOnce(&mut Self) -> UnResult<T>) -> UnResult<T> {
        if self.depth >= MAX_DEPTH { return self.error("Parse nesting limit exceeded"); }
        self.depth += 1;
        let value = action(self);
        self.depth -= 1;
        value
    }
    fn expression(&mut self, min: u8) -> UnResult<Expr> {
        self.with_depth(|s| {
            let tok = s.take();
            let mut left = match tok.kind {
                TokKind::Number => Expr::Literal(Value::Int(tok.value.parse().map_err(|_| "Invalid integer")?)),
                TokKind::Text => Expr::Literal(Value::Text(tok.value)),
                TokKind::Symbol if tok.value == "[" => {
                    s.need("]")?;
                    Expr::EmptyList
                }
                TokKind::Name if tok.value == "tasklist" => {
                    s.need("(")?;
                    s.need(")")?;
                    Expr::TaskList
                }
                TokKind::Name if tok.value == "records" && s.at(".") => {
                    s.need(".")?;
                    s.need("read")?;
                    s.need("(")?;
                    if s.cur().kind!=TokKind::Text {return s.error("records.read requires literal namespace");}
                    let namespace=s.take().value;
                    s.need(")")?;
                    Expr::RecordsRead(namespace)
                }
                TokKind::Name if tok.value == "recordset" => {
                    s.need("(")?;
                    let mut definitions=Vec::new();
                    while !s.at(")") {
                        if s.cur().kind!=TokKind::Text {return s.error("Expected schema field string");}
                        definitions.push(s.take().value);
                        if definitions.len()>MAX_RECORD_FIELDS {return s.error("Record schema exceeds 6 fields");}
                        if !s.at(")") {s.need(",")?;}
                    }
                    s.need(")")?;
                    Expr::RecordSchema(definitions)
                }
                TokKind::Name if tok.value == "size" => {
                    s.need("(")?;
                    let arg = s.expression(0)?;
                    s.need(")")?;
                    Expr::Size(Box::new(arg))
                }
                TokKind::Name if tok.value == "true" => Expr::Literal(Value::Bool(true)),
                TokKind::Name if tok.value == "false" => Expr::Literal(Value::Bool(false)),
                TokKind::Name if tok.value == "not" => Expr::Unary(tok.value, Box::new(s.expression(7)?)),
                TokKind::Name if !is_reserved(&tok.value) => {
                    if s.at("(") && s.functions.contains_key(&tok.value) {
                        let arity = s.functions[&tok.value];
                        s.need("(")?;
                        let mut args=Vec::new();
                        if !s.at(")") {
                            loop {
                                if args.len()>=6 {return s.error("Function argument limit exceeded");}
                                args.push(s.expression(0)?);
                                if s.at(")") {break;}
                                s.need(",")?;
                            }
                        }
                        s.need(")")?;
                        if args.len()!=arity {return s.error("Function argument count mismatch");}
                        Expr::Call(tok.value,args)
                    } else if s.at("(")&&matches!(tok.value.as_str(),"sum"|"min"|"max"|"avg"){
                        s.need("(")?;let name=s.identifier()?;s.need(",")?;
                        let field=s.query_field()?;s.need(")")?;
                        Expr::Aggregate(tok.value,name,field)
                    } else if s.at("."){
                        if !s.row_aliases.contains(&tok.value){return s.error("Unexpected character: row field outside iteration");}
                        s.take();
                        Expr::RowField(tok.value,s.query_field()?)
                    } else { Expr::Var(tok.value) }
                }
                TokKind::Symbol if tok.value == "-" => Expr::Unary(tok.value, Box::new(s.expression(7)?)),
                TokKind::Symbol if tok.value == "(" => {
                    let inner = s.expression(0)?;
                    s.need(")")?;
                    inner
                }
                _ => return s.error("Expected expression"),
            };
            while matches!(s.cur().kind, TokKind::Name | TokKind::Symbol) {
                let Some(p) = Self::precedence(&s.cur().value) else { break; };
                if p < min { break; }
                let op = s.take().value;
                let right = s.expression(p + 1)?;
                left = Expr::Binary(op, Box::new(left), Box::new(right));
            }
            Ok(left)
        })
    }
    fn block(&mut self) -> UnResult<Vec<Statement>> {
        self.with_depth(|s| {
            s.need("{")?;
            let body = s.statements(true)?;
            s.need("}")?;
            Ok(body)
        })
    }
    fn function_block(&mut self) -> UnResult<Vec<FunctionStmt>> {
        self.with_depth(|s| {
            s.need("{")?;
            let mut body=Vec::new();
            while !s.at("}") {
                if s.at(";"){s.take();continue;}
                if s.cur().kind!=TokKind::Name{return s.error("Expected function statement");}
                let keyword=s.take().value;
                let stmt=match keyword.as_str(){
                    "let"|"set"=>{
                        let name=s.identifier()?;
                        let declared=if keyword=="let" && s.at(":"){s.take();Some(s.scalar_type()?)}else{None};
                        s.need("=")?;
                        let expr=s.expression(0)?;
                        if keyword=="let"{FunctionStmt::Let(name,declared,expr)}else{FunctionStmt::Set(name,expr)}
                    }
                    "if"=>{
                        let cond=s.expression(0)?;
                        let yes=s.function_block()?;
                        let no=if s.at("else"){s.take();s.function_block()?}else{Vec::new()};
                        FunctionStmt::If(cond,yes,no)
                    }
                    "return"=>FunctionStmt::Return(s.expression(0)?),
                    _=>return s.error("Forbidden function statement"),
                };
                body.push(stmt);
                if body.len()>128{return s.error("Function body quota exceeded");}
                while s.at(";"){s.take();}
            }
            s.need("}")?;
            Ok(body)
        })
    }
    fn query_field(&mut self)->UnResult<String>{
        if self.cur().kind!=TokKind::Name{return self.error("Expected query field");}
        Ok(self.take().value)
    }
    fn predicate(&mut self,min:u8,depth:usize,count:&mut usize)->UnResult<crate::query::Predicate>{
        use crate::query::Predicate;
        if depth>8{return self.error("Query predicate nesting exceeded");}
        let mut left=if self.at("("){
            self.take();let inner=self.predicate(0,depth+1,count)?;self.need(")")?;inner
        }else{
            *count+=1;if *count>8{return self.error("Query comparison quota exceeded");}
            let field=self.query_field()?;
            if self.cur().kind!=TokKind::Symbol||!matches!(self.cur().value.as_str(),"="|"=="|"!="|"<"|"<="|">"|">="){return self.error("Expected query comparison");}
            let op=self.take().value;
            let value=match self.expression(7)?{
                Expr::Literal(v @ (Value::Int(_)|Value::Text(_)|Value::Bool(_)))=>v,
                Expr::Unary(op,x) if op=="-"=>match *x{Expr::Literal(Value::Int(n))=>Value::Int(-n),_=>return self.error("Query requires literal")},
                _=>return self.error("Query requires scalar literal"),
            };
            Predicate::Compare(field,op,value)
        };
        loop{
            let precedence=if self.at("and") {2}else if self.at("or"){1}else{break;};
            if precedence<min{break;}
            let op=self.take().value;
            let right=self.predicate(precedence+1,depth+1,count)?;
            left=if op=="and"{Predicate::And(Box::new(left),Box::new(right))}else{Predicate::Or(Box::new(left),Box::new(right))};
        }
        Ok(left)
    }
    fn select_query(&mut self)->UnResult<crate::Query>{
        self.need("select")?;
        let table=self.identifier()?;
        let join=if self.at("join")||self.at("inner"){
            if self.at("inner"){self.take();}
            self.need("join")?;
            let right=self.identifier()?;
            self.need("on")?;
            if self.identifier()?!=table{return self.error("JOIN left qualifier must match SELECT table");}
            self.need(".")?;let left_key=self.query_field()?;
            if !self.at("=")&&!self.at("=="){return self.error("JOIN requires equality");}
            self.take();
            if self.identifier()?!=right{return self.error("JOIN right qualifier must match JOIN table");}
            self.need(".")?;let right_key=self.query_field()?;
            Some(crate::query::Join{table:right,left_key,right_key})
        }else{None};
        let filter=if self.at("where"){self.take();Some(self.predicate(0,0,&mut 0)?)}else{None};
        let order=if self.at("order"){
            self.take();self.need("by")?;let field=self.query_field()?;
            let desc=if self.at("desc"){self.take();true}else if self.at("asc"){self.take();false}else{return self.error("Expected asc or desc");};
            Some((field,desc))
        }else{None};
        Ok(crate::Query{table,join,filter,order})
    }
    fn statement(&mut self) -> UnResult<Statement> {
        if self.cur().kind != TokKind::Name { return self.error("Unknown statement: expected keyword"); }
        let keyword = self.take().value;
        match keyword.as_str() {
            "table" => {
                if self.depth!=0{return self.error("Table must be top-level");}
                let name=self.identifier()?;
                self.need("=")?;
                let schema=self.expression(0)?;
                if !matches!(schema,Expr::RecordSchema(_)){return self.error("Table requires recordset schema");}
                let body=self.block()?;
                if body.iter().any(|s|!matches!(s,Statement::Route(_)|Statement::Page(Expr::Literal(Value::Text(_)))|Statement::Permit(_,_)|Statement::Index(_,_)|Statement::On(_, _))){
                    return self.error("Unsupported table declaration");
                }
                Ok(Statement::Table(name,schema,body))
            }
            "index" => {
                if self.depth!=1{return self.error("Index must be a table declaration");}
                let name=self.identifier()?;
                self.need("(")?;
                let mut fields=vec![self.identifier()?];
                while self.at(","){
                    self.take();
                    if fields.len()>=3{return self.error("Index field limit exceeded");}
                    fields.push(self.identifier()?);
                }
                self.need(")")?;
                if fields.iter().collect::<std::collections::BTreeSet<_>>().len()!=fields.len(){return self.error("Duplicate index field");}
                Ok(Statement::Index(name,fields))
            }
            "fn" => {
                if self.depth != 0 {return self.error("Function must be top-level");}
                let name=self.identifier()?;
                if self.functions.len()>=32 || self.functions.contains_key(&name) {
                    return self.error("Duplicate function or function limit exceeded");
                }
                self.need("(")?;
                let mut params=Vec::new();
                if !self.at(")") {
                    loop {
                        if params.len()>=6 {return self.error("Function parameter limit exceeded");}
                        let p=self.identifier()?;
                        self.need(":")?;
                        params.push((p,self.scalar_type()?));
                        if self.at(")") {break;}
                        self.need(",")?;
                    }
                }
                self.need(")")?; self.need("->")?;
                let result=self.scalar_type()?;
                let body=self.function_block()?;
                let f=FunctionDef{name:name.clone(),params,result,body};
                f.validate()?;
                self.functions.insert(name,f.params.len());
                Ok(Statement::Function(f))
            }
            "let" | "set" => {
                let name = self.identifier()?;
                let declared = if keyword == "let" && self.at(":") {
                    self.take();
                    if self.cur().kind != TokKind::Name { return self.error("Expected scalar type"); }
                    let kind = match self.cur().value.as_str() {
                        "int" => DeclaredType::Int,
                        "text" => DeclaredType::Text,
                        "bool" => DeclaredType::Bool,
                        _ => return self.error("Unknown scalar type"),
                    };
                    self.take();
                    Some(kind)
                } else { None };
                self.need("=")?;
                if self.at("select"){
                    if keyword!="let"||declared.is_some(){return self.error("Select requires untyped let");}
                    return Ok(Statement::Select(name,self.select_query()?));
                }
                let e = self.expression(0)?;
                if keyword == "let" { Ok(Statement::Let(name, declared, e)) }
                else { Ok(Statement::Set(name, e)) }
            }
            "print" => Ok(Statement::Print(self.expression(0)?)),
            "text" => Ok(Statement::Text(self.expression(0)?)),
            "page" => Ok(Statement::Page(self.expression(0)?)),
            "permit" => {
                if self.cur().kind!=TokKind::Text{return self.error("permit requires a literal action");}
                let action=self.take().value;
                if self.cur().kind!=TokKind::Text{return self.error("permit requires a literal role");}
                Ok(Statement::Permit(action,self.take().value))
            }            "dos" => {
                let name=self.identifier()?;
                self.need("=")?;
                let e=self.expression(0)?;
                if !matches!(e,Expr::RecordSchema(_)){return self.error("dos requires a literal recordset schema");}
                Ok(Statement::Dos(name,e))
            }
            "crud" => Ok(Statement::Crud(self.identifier()?)),
            "route" | "template" => {
                if self.cur().kind!=TokKind::Text{return self.error("route/template requires literal string");}
                let value=self.take().value;
                if keyword=="route"{Ok(Statement::Route(value))}
                else{Ok(Statement::Template(value))}
            }
            "search" => {
                let name=self.identifier()?;
                if self.cur().kind!=TokKind::Text{return self.error("search requires literal field name");}
                Ok(Statement::Search(name,self.take().value))
            }
            "on" => {
                if self.cur().kind!=TokKind::Name || !matches!(self.cur().value.as_str(),"get"|"post"){
                    return self.error("on requires get or post");
                }
                let method=self.take().value;
                Ok(Statement::On(method,self.block()?))
            }
            "require" => {
                let condition=self.expression(0)?;
                if self.cur().kind!=TokKind::Text{return self.error("require needs a literal error message");}
                Ok(Statement::Require(condition,self.take().value))
            }
            "respond" => Ok(Statement::Respond(self.expression(0)?)),
            "transaction" => Ok(Statement::Transaction(self.block()?)),
            "delete" => {
                let table=self.identifier()?;
                self.need("where")?;
                let key=self.query_field()?;
                if !self.at("=")&&!self.at("=="){return self.error("Delete requires equality predicate");}
                self.take();
                Ok(Statement::DeleteNamed(table,key,self.expression(0)?))
            }
            "update" => {
                let table=self.identifier()?;
                self.need("set")?;
                let column=self.query_field()?;
                self.need("=")?;
                if self.query_field()?!=column{return self.error("Update arithmetic must use the same target column");}
                if !self.at("+")&&!self.at("-"){return self.error("Update requires + or -");}
                let op=self.take().value;
                let delta=self.expression(0)?;
                self.need("where")?;
                let key=self.query_field()?;
                if !self.at("=")&&!self.at("=="){return self.error("Update requires equality predicate");}
                self.take();
                let value=self.expression(0)?;
                Ok(Statement::UpdateNamed(table,column,op,delta,key,value))
            }
            "insert" => {
                let name=self.identifier()?;
                if self.at("{"){
                    self.need("{")?;
                    let mut fields=Vec::new();
                    while !self.at("}"){
                        if self.at(";"){self.take();continue;}
                        if fields.len()>=MAX_RECORD_FIELDS{return self.error("Record insert exceeds 6 values");}
                        let field=self.query_field()?;
                        self.need("=")?;
                        fields.push((field,self.expression(0)?));
                        while self.at(";"){self.take();}
                    }
                    self.need("}")?;
                    if fields.is_empty(){return self.error("Named insert requires fields");}
                    return Ok(Statement::InsertNamed(name,fields));
                }
                self.need("(")?;
                let mut fields=Vec::new();
                while !self.at(")") {
                    fields.push(self.expression(0)?);
                    if fields.len()>MAX_RECORD_FIELDS { return self.error("Record insert exceeds 6 values"); }
                    if !self.at(")") { self.need(",")?; }
                }
                self.need(")")?;
                Ok(Statement::Insert(name,fields))
            }
            "rows" => Ok(Statement::Rows(self.identifier()?)),
            "add" => {
                let name = self.identifier()?;
                let title = self.expression(0)?;
                let note = self.expression(0)?;
                Ok(Statement::Add(name, title, note))
            }
            "cards" => Ok(Statement::Cards(self.identifier()?)),
            "push" => {
                let name = self.identifier()?;
                Ok(Statement::Push(name, self.expression(0)?))
            }
            "pop" => Ok(Statement::Pop(self.identifier()?)),
            "items" => Ok(Statement::Items(self.identifier()?)),
            "input" => {
                let name = self.identifier()?;
                Ok(Statement::Input(name, self.expression(0)?))
            }
            "button" => {
                let label = self.expression(0)?;
                let body = self.block()?;
                Ok(Statement::Button(label, body))
            }
            "if" => {
                let cond = self.expression(0)?;
                let yes = self.block()?;
                let no = if self.at("else") { self.take(); self.block()? } else { Vec::new() };
                Ok(Statement::If(cond, yes, no))
            }
            "for" => {
                let name=self.identifier()?;
                self.need("in")?;
                let source=self.identifier()?;
                self.row_aliases.push(name.clone());
                let body=self.block();
                self.row_aliases.pop();
                Ok(Statement::For(name,source,body?))
            }
            "repeat" => {
                let count = self.expression(0)?;
                let body = self.block()?;
                Ok(Statement::Repeat(count, body))
            }
            _ => self.error(&format!("Unknown statement '{keyword}'")),
        }
    }
    fn statements(&mut self, block: bool) -> UnResult<Vec<Statement>> {
        let mut body = Vec::new();
        while self.cur().kind != TokKind::Eof && !(block && self.at("}")) {
            if self.at(";") { self.take(); continue; }
            body.push(self.statement()?);
            while self.at(";") { self.take(); }
        }
        Ok(body)
    }
}
pub fn parse(source: &str) -> UnResult<Vec<Statement>> {
    let tokens = Lexer::new(source).lex()?;
    let mut parser = Parser::new(tokens);
    let body = parser.statements(false)?;
    if parser.cur().kind != TokKind::Eof { return parser.error("Trailing input"); }
    Ok(body)
}
