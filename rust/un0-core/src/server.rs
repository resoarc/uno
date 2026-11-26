//! Trusted UNØ server handler evaluator, implemented in Rust without JS execution.
 //! The HTTP gateway authenticates the actor and owns DØS capabilities.
 //! This module receives only typed scalar values and a parsed .un0 program.
use std::collections::{BTreeSet,BTreeMap};
use crate::{parse, err, Expr, Statement, Value, UnResult, MAX_SAFE_INTEGER};
use crate::vm::Vm;

const MAX_BODY: usize = 130;
const MAX_NEST: usize = 10;

#[derive(Clone, Debug)]
pub struct ServerContext {
    pub method: String,
    pub query: String,
    pub operation: String,
    pub actor: String,
    pub role: String,
    pub fields: Vec<(String, Value)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertIntent {
    pub table:String,
    pub fields:Vec<(String,Value)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateIntent {
    pub table:String,
    pub column:String,
    pub op:String,
    pub delta:i64,
    pub key:String,
    pub value:Value,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteIntent {
    pub table:String,
    pub key:String,
    pub value:Value,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerOutcome {
    pub message: String,
    pub fields: Vec<(String, Value)>,
    pub query_views: Vec<(String,crate::RecordSet)>,
    pub inserts: Vec<InsertIntent>,
    pub updates: Vec<UpdateIntent>,
    pub deletes: Vec<DeleteIntent>,
}
fn scalar(v: &Value) -> bool {
    match v {
        Value::Text(t) => t.encode_utf16().count()<=256 && t.len()<=512 &&
            !t.chars().any(|c| c.is_control()),
        Value::Int(n) => (*n as i128).abs()<=MAX_SAFE_INTEGER,
        Value::Bool(_) => true,
        _ => false,
    }
}
fn inspect_expr(e: &Expr, scope: &BTreeSet<String>, depth: usize)->UnResult<()> {
    if depth>MAX_NEST {return err("handler expression depth");}
    match e {
        Expr::Literal(v) if scalar(v) => Ok(()),
        Expr::RowField(name,field) if scope.contains(&format!("#row:{name}:{field}"))=>Ok(()),
        Expr::Var(k) if scope.contains(k)&&!scope.contains(&format!("#query:{k}")) => Ok(()),
        Expr::Size(x) if matches!(x.as_ref(),Expr::Var(k) if scope.contains(&format!("#query:{k}"))) => Ok(()),
        Expr::Aggregate(op,name,field) if matches!(op.as_str(),"sum"|"min"|"max"|"avg")&&scope.contains(&format!("#aggregate:{name}:{field}"))=>Ok(()),
        Expr::Call(_,args) => {
            for arg in args {inspect_expr(arg,scope,depth+1)?;}
            Ok(())
        }
        Expr::Unary(op, x) if matches!(op.as_str(), "-"|"not") =>
            inspect_expr(x,scope,depth+1),
        Expr::Binary(op,a,b) if matches!(op.as_str(),"=="|"!="|"<"|"<="|">"|">="|"+"|"-"|"*"|"/"|"and"|"or")=>{
            inspect_expr(a,scope,depth+1)?;
            inspect_expr(b,scope,depth+1)
        },
        _ => err("forbidden handler expression or undeclared variable")
    }
}
fn validate(body:&[Statement],scope:&mut BTreeSet<String>,method:&str,depth:usize,count:&mut usize)->UnResult<()>{
    if depth>MAX_NEST {return err("handler nesting quota exceeded");}
    for stmt in body {
        *count+=1;
        if *count>MAX_BODY {return err("handler statement quota exceeded");}
        match stmt {
            Statement::Let(name,declared,expr)=>{
                if depth!=0||scope.contains(name)||name.starts_with("field_")||name.starts_with("request_"){
                    return err("invalid request variable declaration");
                }
                inspect_expr(expr,scope,depth)?;
                if let (Some(kind), Expr::Literal(v)) = (declared,expr) { kind.check(v)?; }
                scope.insert(name.clone());
            }
            Statement::Set(name,expr)=>{
                if !scope.contains(name)||scope.contains(&format!("#query:{name}"))||name.starts_with("request_")||
                  (method=="get"&&name.starts_with("field_")){
                    return err("request variable is read-only or undeclared");
                }
                inspect_expr(expr,scope,depth)?;
            }
            Statement::Require(expr,message)=>{
                if message.is_empty()||message.encode_utf16().count()>120{return err("invalid require message");}
                inspect_expr(expr,scope,depth)?;
            }
            Statement::Respond(expr)=>inspect_expr(expr,scope,depth)?,
            Statement::If(expr,yes,no)=>{
                inspect_expr(expr,scope,depth)?;
                validate(yes,scope,method,depth+1,count)?;
                validate(no,scope,method,depth+1,count)?;
            }
            Statement::Repeat(Expr::Literal(Value::Int(n)),body) if (0..=16).contains(n)=>{
                validate(body,scope,method,depth+1,count)?;
            }
            _=>return err("forbidden request statement"),
        }
    }
    Ok(())
}
/// A transaction is a bounded set of independent writes to distinct tables.
/// No other statements, nesting, or mixing with an implicit named write.
pub fn named_writes(body:&[Statement])->UnResult<Vec<&Statement>>{
    fn target(s:&Statement)->Option<&str>{
        match s{
            Statement::InsertNamed(n,_)|Statement::UpdateNamed(n,_,_,_,_,_)|Statement::DeleteNamed(n,_,_)=>Some(n),
            _=>None
        }
    }
    let mut writes=Vec::new();
    let mut transaction=false;
    for stmt in body{
        if let Statement::Transaction(children)=stmt{
            if transaction||!writes.is_empty()||children.is_empty()||children.len()>3{
                return err("Invalid transaction block");
            }
            transaction=true;
            let mut targets=BTreeSet::new();
            for child in children{
                let name=target(child).ok_or("Transaction permits named writes only")?;
                if !targets.insert(name){return err("Duplicate transaction target");}
                writes.push(child);
            }
        }else if target(stmt).is_some(){
            if transaction||!writes.is_empty(){return err("Multiple named writes require one transaction block");}
            writes.push(stmt);
        }
    }
    Ok(writes)
}
fn validate_handler(body:&[Statement],scope:&mut BTreeSet<String>,method:&str,table:Option<&str>,catalog:&BTreeMap<String,Vec<crate::FieldDef>>)->UnResult<()>{
    let mut count=0;
    let mut queries=0;
    let mut displayed=BTreeSet::new();
    let mut inserts=0;
    named_writes(body)?;
    let mut flattened=Vec::new();
    for stmt in body{
        if let Statement::Transaction(children)=stmt{
            if method!="post"||table.is_none(){return err("Transaction requires native POST");}
            count+=1;
            flattened.extend(children.iter());
        }else{flattened.push(stmt);}
    }
    for stmt in flattened{
        match stmt{
            Statement::DeleteNamed(target,key,value)=>{
                count+=1;inserts+=1;
                if method!="post"||table.is_none()||table==Some(target.as_str())||inserts>3{
                    return err("Named delete requires native POST and distinct target");
                }
                let fields=catalog.get(target).ok_or("Delete target not authorized or unknown")?;
                let f=fields.iter().find(|f|&f.name==key).ok_or("Unknown delete key")?;
                inspect_expr(value,scope,0)?;
                if let Expr::Literal(v)=value{
                    if !matches!((&f.kind,v),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){return err("Delete key type mismatch");}
                }
            }
            Statement::UpdateNamed(target,column,op,delta,key,value)=>{
                count+=1;inserts+=1;
                if method!="post"||table.is_none()||table==Some(target.as_str())||inserts>3{
                    return err("Named update requires native POST and distinct target");
                }
                let fields=catalog.get(target).ok_or("Update target not authorized or unknown")?;
                if !fields.iter().any(|f|&f.name==column&&f.kind==crate::FieldKind::Int)||key==column||
                    !matches!(op.as_str(),"+"|"-"){return err("Invalid update column");}
                let key_def=fields.iter().find(|f|&f.name==key).ok_or("Unknown update key")?;
                inspect_expr(delta,scope,0)?;
                inspect_expr(value,scope,0)?;
                if let Expr::Literal(v)=delta{if !matches!(v,Value::Int(n) if *n>=0){return err("Update delta requires nonnegative integer");}}
                if let Expr::Literal(v)=value{if !matches!((&key_def.kind,v),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){return err("Update key type mismatch");}}
            }
            Statement::InsertNamed(target,assignments)=>{
                count+=1;inserts+=1;
                if method!="post"||table.is_none()||table==Some(target.as_str())||inserts>3{
                    return err("Named insert requires native POST and distinct target");
                }
                let fields=catalog.get(target).ok_or("Insert target not authorized or unknown")?;
                if assignments.len()!=fields.len(){return err("Named insert requires all target fields");}
                let mut seen=BTreeSet::new();
                for (name,expr) in assignments{
                    if !seen.insert(name){return err("Duplicate insert field");}
                    let field=fields.iter().find(|f|&f.name==name).ok_or("Unknown insert field")?;
                    inspect_expr(expr,scope,0)?;
                    if let Expr::Literal(v)=expr{
                        if !matches!((&field.kind,v),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){
                            return err("Insert field type mismatch");
                        }
                    }
                }
            }
            Statement::Select(name,q)=>{
                count+=1;queries+=1;
                if method!="get"||queries>2||scope.contains(name)||name.starts_with("request_")||name.starts_with("field_"){
                    return err("Invalid read-only query declaration");
                }
                table.ok_or("Query requires native table mode")?;
                let fields=q.result_fields(catalog)?;
                scope.insert(name.clone());scope.insert(format!("#query:{name}"));
                for f in fields{
                    scope.insert(format!("#column:{name}:{}",f.name));
                    if f.kind==crate::FieldKind::Int{scope.insert(format!("#aggregate:{name}:{}",f.name));}
                }
            }
            Statement::For(alias,source,body)=>{
                count+=1;
                if method!="get"||scope.contains(alias)||alias.starts_with("field_")||alias.starts_with("request_")||
                    !scope.contains(&format!("#query:{source}")){return err("Invalid query iteration");}
                let mut local=scope.clone();
                let prefix=format!("#column:{source}:");
                for field in scope.iter().filter_map(|s|s.strip_prefix(&prefix)){
                    local.insert(format!("#row:{alias}:{field}"));
                }
                // Only top-level for is allowed. Nested block validation uses
                // the existing scalar-only whitelist; no nested queries/loops.
                validate(body,&mut local,method,1,&mut count)?;
            }
            Statement::Rows(name)=>{
                count+=1;
                if method!="get"||!scope.contains(&format!("#query:{name}"))||!displayed.insert(name){
                    return err("Rows requires a unique read-only query result");
                }
            }
            _=>validate(std::slice::from_ref(stmt),scope,method,0,&mut count)?,
        }
        if count>MAX_BODY{return err("handler statement quota exceeded");}
    }
    Ok(())
}
fn run(body:&[Statement],vm:&mut Vm,depth:usize,message:&mut String,views:&mut Vec<(String,crate::RecordSet)>)->UnResult<()>{
    if depth>MAX_NEST {return err("handler nesting quota exceeded");}
    for stmt in body{
        vm.tick()?;
        match stmt{
            Statement::Transaction(children)=>{
                if depth!=0{return err("Nested transaction denied");}
                // All children were validated as independent named writes.
                run(children,vm,0,message,views)?;
            }
            Statement::DeleteNamed(target,key,value)=>{
                if depth!=0{return err("Nested named delete denied");}
                if vm.vars.get("request_op")==Some(&Value::Text("create".into())){
                    let value=vm.value(value,0)?;
                    if !scalar(&value){return err("Invalid delete key");}
                    vm.delete_intents.push(DeleteIntent{table:target.clone(),key:key.clone(),value});
                }
            }
            Statement::UpdateNamed(target,column,op,delta,key,value)=>{
                if depth!=0{return err("Nested named update denied");}
                if vm.vars.get("request_op")==Some(&Value::Text("create".into())){
                    let Value::Int(delta)=vm.value(delta,0)? else{return err("Update delta requires integer");};
                    if delta<0{return err("Update delta requires nonnegative integer");}
                    let value=vm.value(value,0)?;
                    if !scalar(&value){return err("Invalid update key");}
                    vm.update_intents.push(UpdateIntent{table:target.clone(),column:column.clone(),op:op.clone(),delta,key:key.clone(),value});
                }
            }
            Statement::InsertNamed(target,assignments)=>{
                if depth!=0{return err("Nested named insert denied");}
                if vm.vars.get("request_op")==Some(&Value::Text("create".into())){
                    let mut fields=Vec::new();
                    for (name,expr) in assignments{
                        let value=vm.value(expr,0)?;
                        if !scalar(&value){return err("Invalid insert value");}
                        fields.push((name.clone(),value));
                    }
                    vm.insert_intents.push(InsertIntent{table:target.clone(),fields});
                }
            }
            Statement::Select(name,q)=>{
                let (result,cost)={
                    let source=vm.read_capabilities.get(&q.table).ok_or("Query capability denied")?;
                    let right=q.join.as_ref().map(|j|vm.read_capabilities.get(&j.table).ok_or("JOIN capability denied")).transpose()?;
                    let cost=right.map_or(source.rows.len(),|r|source.rows.len()*r.rows.len());
                    (q.execute(source,right)?,cost)
                };
                for _ in 0..cost{vm.tick()?;}
                if vm.vars.insert(name.clone(),Value::ReadonlyRecords(result)).is_some(){return err("Duplicate query variable");}
            }
            Statement::For(alias,source,body)=>{
                if depth!=0{return err("Nested query iteration denied");}
                let Some(Value::ReadonlyRecords(result))=vm.vars.get(source).cloned() else{return err("Query iteration requires readonly result");};
                if result.rows.len()>32{return err("Query iteration row quota");}
                let keys:Vec<String>=result.fields.iter().map(|f|format!("#row:{alias}:{}",f.name)).collect();
                if keys.iter().any(|k|vm.vars.contains_key(k)){return err("Duplicate row binding");}
                for row in result.rows{
                    vm.tick()?;
                    if row.values.len()!=keys.len()||!row.values.iter().all(scalar){return err("Invalid iteration row");}
                    for (key,value) in keys.iter().zip(row.values){vm.vars.insert(key.clone(),value);}
                    let outcome=run(body,vm,depth+1,message,views);
                    for key in &keys{vm.vars.remove(key);}
                    outcome?;
                }
            }
            Statement::Rows(name)=>{
                let Some(Value::ReadonlyRecords(result))=vm.vars.get(name) else{return err("Query result required");};
                views.push((name.clone(),result.clone()));
            }
            Statement::Let(name,declared,expr)=>{
                if vm.vars.contains_key(name){return err("duplicate handler variable");}
                let v=vm.value(expr,0)?;
                if let Some(kind)=declared { kind.check(&v)?; }
                if !scalar(&v){return err("handler variable type unsupported");}
                vm.vars.insert(name.clone(),v);
            }
            Statement::Set(name,expr)=>{
                let old=vm.vars.get(name).ok_or_else(||"undeclared variable".to_string())?.clone();
                let new=vm.value(expr,0)?;
                if old.kind()!=new.kind()||!scalar(&new){return err("handler type mismatch");}
                vm.vars.insert(name.clone(),new);
            }
            Statement::If(cond,yes,no)=>match vm.value(cond,0)?{
                Value::Bool(true)=>run(yes,vm,depth+1,message,views)?,
                Value::Bool(false)=>run(no,vm,depth+1,message,views)?,
                _=>return err("handler if requires boolean"),
            },
            Statement::Repeat(Expr::Literal(Value::Int(n)),statements)=>{
                for _ in 0..*n {run(statements,vm,depth+1,message,views)?;}
            }
            Statement::Require(cond,reason)=>{
                if vm.value(cond,0)?!=Value::Bool(true){return err(format!("business_rule:{reason}"));}
            }
            Statement::Respond(expr)=>match vm.value(expr,0)?{
                Value::Text(s) if s.encode_utf16().count()<=256 && !s.chars().any(|c|c.is_control())=>*message=s,
                _=>return err("handler respond requires bounded text"),
            },
            _=>return err("invalid handler AST"),
        }
    }
    Ok(())
}
/// Validate every table handler before native schema initialization.
pub fn validate_table_handlers(table:&str,fields:&[crate::FieldDef], statements:&[Statement])->UnResult<()>{
    validate_table_handlers_with_catalog(table,fields,statements,&BTreeMap::from([(table.to_string(),fields.to_vec())]))
}
pub fn validate_table_handlers_with_catalog(table:&str,fields:&[crate::FieldDef],statements:&[Statement],catalog:&BTreeMap<String,Vec<crate::FieldDef>>)->UnResult<()>{
    validate_table_handlers_with_catalogs(table,fields,statements,catalog,&BTreeMap::new())
}
pub fn validate_table_handlers_with_catalogs(table:&str,fields:&[crate::FieldDef],statements:&[Statement],read_catalog:&BTreeMap<String,Vec<crate::FieldDef>>,write_catalog:&BTreeMap<String,Vec<crate::FieldDef>>)->UnResult<()>{
    let mut seen=BTreeSet::new();
    for stmt in statements{
        if let Statement::On(method,body)=stmt{
            if !seen.insert(method) || !matches!(method.as_str(),"get"|"post"){return err("duplicate or invalid table handler");}
            let mut scope:BTreeSet<String>=["request_method","request_query","request_op","request_actor","request_role"].iter().map(|s|s.to_string()).collect();
            for field in fields {scope.insert(format!("field_{}",field.name));}
            validate_handler(body,&mut scope,method,Some(table),if method=="post"{write_catalog}else{read_catalog})?;
        }
    }
    Ok(())
}
pub fn execute_server_handler(source:&str, context:&ServerContext)->UnResult<ServerOutcome>{
    execute_server_handler_for_table(source,None,context)
}
/// The trusted router supplies the selected namespace, never a form value.
pub fn execute_server_handler_for_table(source:&str, table:Option<&str>, context:&ServerContext)->UnResult<ServerOutcome>{
    execute_server_handler_with_snapshot(source,table,context,None)
}
/// Snapshot is supplied only by the authenticated native GET router.
pub fn execute_server_handler_with_snapshot(source:&str, table:Option<&str>, context:&ServerContext,snapshot:Option<crate::RecordSet>)->UnResult<ServerOutcome>{
    let mut snapshots=BTreeMap::new();
    if let Some(snapshot)=snapshot{
        snapshots.insert(table.ok_or("Query snapshot requires table")?.to_string(),snapshot);
    }
    execute_server_handler_with_snapshots(source,table,context,snapshots)
}
/// Only the authenticated native router may supply snapshots. Verify declared
/// schemas, exact dependency set and cross-table ACLs again at this boundary.
pub fn execute_server_handler_with_snapshots(source:&str,table:Option<&str>,context:&ServerContext,snapshots:BTreeMap<String,crate::RecordSet>)->UnResult<ServerOutcome>{
    if !matches!(context.method.as_str(),"get"|"post") ||
       context.query.encode_utf16().count()>80 ||
       !matches!(context.operation.as_str(),""|"create"|"update"|"delete") ||
       context.actor.is_empty()||context.actor.len()>64 ||
       !matches!(context.role.as_str(),"viewer"|"editor"|"owner") ||
       context.fields.len()>6 ||context.fields.iter().any(|(k,v)|
         k.len()>30||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_')||!scalar(v)){
        return err("invalid trusted request context");
    }
    let tree=parse(source)?;
    let mut handler=None;
    let mut schema=None;
    let mut handler_seen=BTreeSet::new();
    let statements=if let Some(name)=table{
        if tree.iter().any(|s|!matches!(s,Statement::Table(_,_,_)|Statement::Function(_))){
            return err("mixed table and legacy declarations");
        }
        let mut selected=None;
        let mut seen=BTreeSet::new();
        for stmt in &tree {
            if let Statement::Table(n,Expr::RecordSchema(defs),body)=stmt{
                if !seen.insert(n){return err("duplicate table");}
                if n==name{schema=Some(crate::parse_record_schema(defs)?);selected=Some(body.as_slice());}
            }
        }
        selected.ok_or("unknown table")?
    }else{
        if tree.iter().any(|s|matches!(s,Statement::Table(_,_,_))){return err("explicit table selection required");}
        tree.as_slice()
    };
    for stmt in statements {
        match stmt {
            Statement::On(method, body) => {
                if !handler_seen.insert(method.clone()) {return err("duplicate request handler");}
                if method==&context.method{handler=Some(body.as_slice());}
            },
            Statement::Dos(_, Expr::RecordSchema(defs)) => {
                if schema.is_some() {return err("multiple DØS schemas");}
                schema=Some(crate::parse_record_schema(defs)?);
            },
            _=>{},
        }
    }
    let schema=schema.ok_or_else(||"DØS schema required".to_string())?;
    if schema.fields.len()!=context.fields.len(){return err("request field/schema mismatch");}
    for (def,(name,value)) in schema.fields.iter().zip(&context.fields){
        if def.name!=*name || match (&def.kind, value) {
            (crate::FieldKind::Text,Value::Text(_))=>false,
            (crate::FieldKind::Int,Value::Int(_))=>false,
            (crate::FieldKind::Bool,Value::Bool(_))=>false,
            _=>true,
        } {return err("request field/schema mismatch");}
    }
    let mut vm=Vm::new();
    vm.install_functions(&tree);
    let mut catalog=BTreeMap::new();
    if let Some(name)=table{catalog.insert(name.to_string(),schema.fields.clone());}
    let mut dependencies=BTreeSet::new();
    if let Some(body)=handler{
        for stmt in body{
            if let Statement::Select(_,q)=stmt{dependencies.extend(q.dependencies().map(str::to_string));}
        }
    }
    fn read_rank(body:&[Statement])->UnResult<u8>{
        let mut levels=body.iter().filter_map(|s|match s{
            Statement::Permit(action,role) if action=="read"=>Some(role.as_str()),_=>None
        });
        let rank=match levels.next(){Some("viewer")=>1,Some("editor")=>2,Some("owner")=>3,_=>return err("Explicit read policy required")};
        if levels.next().is_some(){return err("Duplicate read policy");}
        Ok(rank)
    }
    let actor_rank=match context.role.as_str(){"viewer"=>1,"editor"=>2,"owner"=>3,_=>0};
    for (name,snapshot) in snapshots{
        let current=table.ok_or("Query snapshot requires table")?;
        if context.method!="get"||snapshot.rows.len()>32{return err("Invalid query snapshot");}
        let expected=if name==current{schema.fields.clone()}else{
            if !dependencies.contains(&name){return err("Unexpected query capability");}
            let (defs,body)=tree.iter().find_map(|s|match s{
                Statement::Table(n,Expr::RecordSchema(defs),body) if n==&name=>Some((defs,body)),_=>None
            }).ok_or("Unknown query target")?;
            let from=read_rank(statements)?;
            let to=read_rank(body)?;
            if actor_rank<from||actor_rank<to||from<to{return err("Query target read denied");}
            crate::parse_record_schema(defs)?.fields
        };
        if snapshot.fields!=expected{return err("Invalid query snapshot schema");}
        let mut ids=BTreeSet::new();
        for row in &snapshot.rows{
            if row.id==0||row.id>4096||!ids.insert(row.id)||row.values.len()!=snapshot.fields.len()||
                !row.values.iter().zip(&snapshot.fields).all(|(v,f)|scalar(v)&&matches!((&f.kind,v),
                  (crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_)))){
                return err("Invalid query row");
            }
        }
        catalog.insert(name.clone(),expected);
        vm.read_capabilities.insert(name,snapshot);
        vm.query_aggregates=true;
    }
    for (k,v) in [
        ("request_method",Value::Text(context.method.to_uppercase())),
        ("request_query",Value::Text(context.query.clone())),
        ("request_op",Value::Text(context.operation.clone())),
        ("request_actor",Value::Text(context.actor.clone())),
        ("request_role",Value::Text(context.role.clone())),
    ] {vm.vars.insert(k.to_string(),v);}
    let mut scope: BTreeSet<String>=vm.vars.keys().cloned().collect();
    for (key,value) in &context.fields {
        let name=format!("field_{key}");
        if scope.contains(&name){return err("duplicate request field");}
        scope.insert(name.clone());
        vm.vars.insert(name,value.clone());
    }
    // POST carries no database snapshot. The source declares the only
    // allowable write destinations; the native gateway must commit intents.
    if context.method=="post" && table.is_some(){
        fn write_rank(body:&[Statement],permission:&str)->UnResult<u8>{
            let mut levels=body.iter().filter_map(|s|match s{
                Statement::Permit(action,role) if action==permission=>Some(role.as_str()),_=>None
            });
            let rank=match levels.next(){Some("viewer")=>1,Some("editor")=>2,Some("owner")=>3,_=>return err("Explicit write policy required")};
            if levels.next().is_some(){return err("Duplicate write policy");}
            Ok(rank)
        }
        if let Some(body)=handler{
            for stmt in named_writes(body)?{
                if let Statement::InsertNamed(name,_)|Statement::UpdateNamed(name,_,_,_,_,_)|Statement::DeleteNamed(name,_,_)=stmt{
                    let (defs,destination)=tree.iter().find_map(|s|match s{
                        Statement::Table(n,Expr::RecordSchema(defs),body) if n==name=>Some((defs,body)),_=>None
                    }).ok_or("Unknown insert target")?;
                    let from=write_rank(statements,"write")?;
                    let to=write_rank(destination,if matches!(stmt,Statement::DeleteNamed(_,_,_)){"delete"}else{"write"})?;
                    if actor_rank<from||actor_rank<to||from<to{return err("Insert target write denied");}
                    if destination.iter().any(|s|matches!(s,Statement::On(m,b) if m=="post"&&b.iter().any(|s|matches!(s,Statement::Transaction(_)|Statement::InsertNamed(_, _)|Statement::UpdateNamed(_,_,_,_,_,_)|Statement::DeleteNamed(_,_,_))))){
                        return err("Chained named inserts denied");
                    }
                    catalog.insert(name.clone(),crate::parse_record_schema(defs)?.fields);
                }
            }
        }
    }
    let mut message=String::new();
    let mut query_views=Vec::new();
    if let Some(body)=handler {
        validate_handler(body,&mut scope,&context.method,table,&catalog)?;
        run(body,&mut vm,0,&mut message,&mut query_views)?;
    }
    let mut fields=Vec::new();
    for (key,_) in &context.fields {
        let value=vm.vars.get(&format!("field_{key}")).cloned()
            .ok_or_else(||"missing request field".to_string())?;
        if !scalar(&value){return err("invalid transformed field");}
        fields.push((key.clone(),value));
    }
    // Validate dynamic values against the destination schema as well.
    for intent in &vm.insert_intents{
        let defs=catalog.get(&intent.table).ok_or("Insert capability denied")?;
        for (name,v) in &intent.fields{
            let f=defs.iter().find(|f|&f.name==name).ok_or("Unknown insert field")?;
            if !matches!((&f.kind,v),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){
                return err("Insert field type mismatch");
            }
        }
    }
    for intent in &vm.update_intents{
        let defs=catalog.get(&intent.table).ok_or("Update capability denied")?;
        let f=defs.iter().find(|f|f.name==intent.key).ok_or("Unknown update key")?;
        if !matches!((&f.kind,&intent.value),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){
            return err("Update key type mismatch");
        }
    }
    for intent in &vm.delete_intents{
        let defs=catalog.get(&intent.table).ok_or("Delete capability denied")?;
        let f=defs.iter().find(|f|f.name==intent.key).ok_or("Unknown delete key")?;
        if !matches!((&f.kind,&intent.value),(crate::FieldKind::Int,Value::Int(_))|(crate::FieldKind::Text,Value::Text(_))|(crate::FieldKind::Bool,Value::Bool(_))){
            return err("Delete key type mismatch");
        }
    }
    Ok(ServerOutcome{message,fields,query_views,inserts:vm.insert_intents,updates:vm.update_intents,deletes:vm.delete_intents})
}
#[cfg(test)]
mod tests{
    use super::*;
    const SRC:&str=r#"page "Orders"
dos orders = recordset("title:text","unit:int","quantity:int","total:int")
crud orders
on get {if request_query != "" {respond request_actor + ":" + request_query}}
on post {
 require field_quantity > 0 "quantity_required"
 let subtotal = field_unit * field_quantity
 if subtotal >= 10000 { set field_total = subtotal - 1000 }
 else {set field_total = subtotal}
}"#;
    fn context(method:&str)->ServerContext{
        ServerContext{method:method.into(),query:"shoe".into(),operation:"create".into(),
          actor:"alice".into(),role:"editor".into(),fields:vec![
            ("title".into(),Value::Text("box".into())),
            ("unit".into(),Value::Int(5000)),
            ("quantity".into(),Value::Int(3)),
            ("total".into(),Value::Int(0))
          ]}
    }
    #[test]fn request_logic_matches_native_semantics(){
        let post=execute_server_handler(SRC,&context("post")).unwrap();
        assert_eq!(post.fields[3].1,Value::Int(14000));
        let get=execute_server_handler(SRC,&context("get")).unwrap();
        assert_eq!(get.message,"alice:shoe");
        let mut bad=context("post");
        bad.fields[2].1=Value::Int(0);
        assert!(execute_server_handler(SRC,&bad).unwrap_err().contains("business_rule"));
    }
    #[test]fn explicit_transaction_shape_and_intents(){
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            permit "write" "owner"
            on post {
                transaction {
                    insert logs {title=field_title;}
                    update stock set quantity=quantity-field_quantity where title==field_title;
                    delete reservations where title==field_title;
                }
            }
        }
        table logs=recordset("title:text"){permit "write" "owner"}
        table stock=recordset("quantity:int","title:text"){permit "write" "editor"}
        table reservations=recordset("title:text"){permit "delete" "owner"}"#;
        let mut c=context("post");c.role="owner".into();
        let evaluate=|s:&str,c:&ServerContext|execute_server_handler_for_table(s,Some("orders"),c);
        let out=evaluate(src,&c).unwrap();
        assert_eq!(out.inserts.len(),1);assert_eq!(out.updates.len(),1);assert_eq!(out.deletes.len(),1);
        assert_eq!(out.inserts[0].table,"logs");assert_eq!(out.updates[0].table,"stock");assert_eq!(out.deletes[0].table,"reservations");
        for bad in [
            src.replace("transaction {","transaction {} transaction {"),
            src.replace("transaction {","transaction { transaction {}"),
            src.replace("transaction {","transaction { respond \"bad\";"),
            src.replace("transaction {","transaction { delete reservations where title==field_title;"),
            src.replace("transaction {","delete reservations where title==field_title; transaction {"),
            src.replace("insert logs","insert orders"),
            src.replace("delete reservations","delete logs"),
            src.replace("delete reservations where title==field_title","delete reservations where title==1"),
            src.replace("permit \"write\" \"owner\"\n            on post","permit \"write\" \"editor\"\n            on post"),
        ]{assert!(evaluate(&bad,&c).is_err(),"{bad}");}
        c.operation="update".into();
        let out=evaluate(src,&c).unwrap();
        assert!(out.inserts.is_empty()&&out.updates.is_empty()&&out.deletes.is_empty());
    }
    #[test]fn bounded_iteration_scope_types_and_quota(){
        use crate::{RecordSet,GenericRecord,parse_record_schema};
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            on get {
                let found=select orders order by quantity asc;
                let total:int=0;
                let selected:int=0;
                for row in found {
                    if row.quantity > 1 {
                        set total=total+row.quantity;
                        set selected=selected+1;
                        respond row.title;
                    }
                }
                if total==5 and selected==2 {respond "five";}
            }
        }"#;
        let schema=parse_record_schema(&["title:text".into(),"unit:int".into(),"quantity:int".into(),"total:int".into()]).unwrap();
        let snap=RecordSet{fields:schema.fields,rows:[(1,3),(2,0),(3,2)].into_iter().map(|(id,n)|GenericRecord{id,values:vec![Value::Text("x".into()),Value::Int(5),Value::Int(n),Value::Int(0)]}).collect(),next_id:4};
        let evaluate=|s:&str,r:RecordSet|execute_server_handler_with_snapshot(s,Some("orders"),&context("get"),Some(r));
        assert_eq!(evaluate(src,snap.clone()).unwrap().message,"five");
        let mut empty=snap.clone();empty.rows.clear();
        assert_eq!(evaluate(src,empty).unwrap().message,"");
        for bad in [
            src.replace("row.quantity","row.missing"),
            src.replace("row.quantity","other.quantity"),
            src.replace("for row in found","for total in found"),
            src.replace("for row in found","for request_actor in found"),
            src.replace("for row in found","for row in total"),
            src.replace("if total==5","if row.quantity==5"),
            src.replace("set selected=selected+1;","set found=1;"),
            src.replace("set selected=selected+1;","set row=1;"),
            src.replace("set selected=selected+1;","let x=1;"),
            src.replace("set selected=selected+1;","for inner in found {respond inner.title;}"),
            src.replace("set selected=selected+1;","set total=row.title;"),
            src.replace("set selected=selected+1;","set row.quantity=1;"),
            src.replace("set selected=selected+1;","set field_quantity=1;"),
            src.replace("set selected=selected+1;","let extra=select orders;"),
        ]{assert!(evaluate(&bad,snap.clone()).is_err(),"{bad}");}
        let mut too_many=snap.clone();
        too_many.rows=(1..=33).map(|id|GenericRecord{id,values:vec![Value::Text("x".into()),Value::Int(5),Value::Int(2),Value::Int(0)]}).collect();
        assert!(evaluate(src,too_many).is_err());
        let mut full=snap.clone();
        full.rows=(1..=32).map(|id|GenericRecord{id,values:vec![Value::Text("x".into()),Value::Int(5),Value::Int(2),Value::Int(0)]}).collect();
        assert!(evaluate(src,full.clone()).is_ok());
        let expensive=src.replace("set total=total+row.quantity;","repeat 16 { repeat 16 { set total=total+row.quantity; } }");
        assert!(evaluate(&expensive,full).unwrap_err().contains("quota"));
        assert!(parse("for row in found {set row.quantity=1;}").is_err());
        assert!(parse("fn f()->int{return row.quantity;}").is_err());
    }
    #[test]fn join_capability_checks_both_schemas_and_roles(){
        use crate::{RecordSet,GenericRecord,parse_record_schema};
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            permit "read" "editor"
            on get {
                let found=select stock join prices on stock.code==prices.code where right_price>=1 order by right_price desc;
                rows found;
                let n:int=sum(found,right_price);
                if n==5 {respond "five";}
            }
        }
        table stock=recordset("code:text"){permit "read" "viewer"}
        table prices=recordset("code:text","price:int"){permit "read" "editor"}"#;
        let stock=RecordSet{fields:parse_record_schema(&["code:text".into()]).unwrap().fields,rows:vec![GenericRecord{id:1,values:vec![Value::Text("x".into())]}],next_id:2};
        let prices=RecordSet{fields:parse_record_schema(&["code:text".into(),"price:int".into()]).unwrap().fields,rows:vec![GenericRecord{id:1,values:vec![Value::Text("x".into()),Value::Int(5)]}],next_id:2};
        let snapshots=BTreeMap::from([("stock".into(),stock.clone()),("prices".into(),prices.clone())]);
        let out=execute_server_handler_with_snapshots(src,Some("orders"),&context("get"),snapshots.clone()).unwrap();
        assert_eq!(out.message,"five");assert_eq!(out.query_views[0].1.rows.len(),1);
        let mut owner=context("get");owner.role="owner".into();
        let bad=src.replace("table prices=recordset(\"code:text\",\"price:int\"){permit \"read\" \"editor\"}","table prices=recordset(\"code:text\",\"price:int\"){permit \"read\" \"owner\"}");
        assert!(execute_server_handler_with_snapshots(&bad,Some("orders"),&owner,snapshots.clone()).is_err());
        let mut viewer=context("get");viewer.role="viewer".into();
        assert!(execute_server_handler_with_snapshots(src,Some("orders"),&viewer,snapshots.clone()).is_err());
        assert!(execute_server_handler_with_snapshots(src,Some("orders"),&owner,BTreeMap::from([("stock".into(),stock)])).is_err());
        assert!(execute_server_handler_with_snapshots(src,Some("orders"),&owner,BTreeMap::from([("prices".into(),prices)])).is_err());
        assert!(execute_server_handler_with_snapshots(&src.replace("stock.code==prices.code","stock.code==prices.price"),Some("orders"),&owner,snapshots).is_err());
    }
    #[test]fn cross_table_capabilities_validate_schema_policy_and_exact_dependency(){
        use crate::{RecordSet,GenericRecord,parse_record_schema};
        // Forward reference, distinct field schema and an explicit lower read ACL.
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            permit "read" "editor"
            on get {
                let found=select inventory where available >= 1 order by available desc;
                rows found;
                if sum(found,available)==7 {respond "seven";}
            }
        }
        table inventory=recordset("available:int","name:text"){permit "read" "viewer"}
        table private=recordset("available:int","name:text"){permit "read" "owner"}"#;
        let schema=parse_record_schema(&["available:int".into(),"name:text".into()]).unwrap();
        let snap=RecordSet{fields:schema.fields,rows:vec![
            GenericRecord{id:1,values:vec![Value::Int(3),Value::Text("USB".into())]},
            GenericRecord{id:2,values:vec![Value::Int(4),Value::Text("LAN".into())]},
        ],next_id:3};
        let evaluate=|s:&str,c:&ServerContext,ns:&str,r:RecordSet|
            execute_server_handler_with_snapshots(s,Some("orders"),c,BTreeMap::from([(ns.into(),r)]));
        let out=evaluate(src,&context("get"),"inventory",snap.clone()).unwrap();
        assert_eq!(out.message,"seven");
        assert_eq!(out.query_views[0].1.rows[0].id,2);
        assert!(execute_server_handler_for_table(src,Some("orders"),&context("get")).is_err());
        let mut viewer=context("get");viewer.role="viewer".into();
        assert!(evaluate(src,&viewer,"inventory",snap.clone()).is_err());
        let mut owner=context("get");owner.role="owner".into();
        // Even an owner cannot use a query dependency that would leak on an editor page.
        assert!(evaluate(&src.replace("select inventory","select private"),&owner,"private",snap.clone()).is_err());
        assert!(evaluate(src,&owner,"private",snap.clone()).is_err());
        assert!(evaluate(src,&context("post"),"inventory",snap.clone()).is_err());
        assert!(evaluate(&src.replace("permit \"read\" \"viewer\"",""),&owner,"inventory",snap.clone()).is_err());
        assert!(evaluate(&src.replace("permit \"read\" \"viewer\"","permit \"read\" \"viewer\" permit \"read\" \"viewer\""),&owner,"inventory",snap.clone()).is_err());
        let mut invalid=snap.clone();invalid.rows[0].values[0]=Value::Text("wrong".into());
        assert!(evaluate(src,&owner,"inventory",invalid).is_err());
        let mut invalid=snap.clone();invalid.fields.swap(0,1);
        assert!(evaluate(src,&owner,"inventory",invalid).is_err());
        let mut invalid=snap.clone();invalid.rows[0].id=2;
        assert!(evaluate(src,&owner,"inventory",invalid).is_err());
        let bad=src.replace("sum(found,available)","sum(found,quantity)");
        assert!(evaluate(&bad,&owner,"inventory",snap.clone()).is_err());
        assert!(execute_server_handler_with_snapshots(src,Some("orders"),&owner,BTreeMap::from([("inventory".into(),snap.clone()),("private".into(),snap)])).is_err());
    }
    #[test]fn compound_queries_and_aggregates(){
        use crate::{RecordSet,GenericRecord,parse_record_schema};
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            on get {
                let found=select orders where quantity = 1 or quantity >= 3 and title == "a" order by quantity desc;
                rows found;
                let n:int=size(found);
                let s:int=sum(found,quantity);
                if n==2 and s==4 and min(found,quantity)==1 and max(found,quantity)==3 and avg(found,quantity)==2 {respond "ok";}
            }
        }"#;
        let schema=parse_record_schema(&["title:text".into(),"unit:int".into(),"quantity:int".into(),"total:int".into()]).unwrap();
        let snap=RecordSet{fields:schema.fields,rows:[(1,1,"b"),(2,3,"a"),(3,3,"b"),(4,0,"a")].into_iter().map(|(id,n,t)|GenericRecord{id,values:vec![Value::Text(t.into()),Value::Int(5),Value::Int(n),Value::Int(0)]}).collect(),next_id:5};
        let evaluate=|s:&str|execute_server_handler_with_snapshot(s,Some("orders"),&context("get"),Some(snap.clone()));
        let out=evaluate(src).unwrap();
        assert_eq!(out.message,"ok");
        assert_eq!(out.query_views[0].1.rows.iter().map(|r|r.id).collect::<Vec<_>>(),vec![2,1]);
        let grouped=src.replace("quantity = 1 or quantity >= 3 and title == \"a\"","(quantity = 1 or quantity >= 3) and title == \"a\"");
        assert_eq!(evaluate(&grouped).unwrap().query_views[0].1.rows.len(),1);
        let empty=src.replace("quantity = 1 or quantity >= 3 and title == \"a\"","quantity < -10");
        assert_eq!(evaluate(&empty).unwrap().query_views[0].1.rows.len(),0);
        for bad in [src.replace("title == \"a\"","missing == \"a\""),src.replace("title == \"a\"","title == 1"),src.replace("sum(found,quantity)","sum(found,title)"),src.replace("sum(found,quantity)","sum(missing,quantity)"),src.replace("sum(found,quantity)","sum(found,missing)"),src.replace("let s:int=sum(found,quantity);","let s:int=sum(found,quantity); set found=1;")]{
            assert!(evaluate(&bad).is_err(),"{bad}");
        }
        let false_branch=src.replace("max(found,quantity)==3","max(found,title)==3");
        assert!(evaluate(&false_branch).is_err());
        let empty_min=empty.replace("sum(found,quantity)","min(found,quantity)");
        assert!(evaluate(&empty_min).is_err());
        let eight="quantity==1 and ".repeat(7)+"quantity==1";
        let nine="quantity==1 and ".repeat(8)+"quantity==1";
        assert!(evaluate(&src.replace("quantity = 1 or quantity >= 3 and title == \"a\"",&eight)).is_ok());
        assert!(evaluate(&src.replace("quantity = 1 or quantity >= 3 and title == \"a\"",&nine)).is_err());
        let nested="(".repeat(9)+"quantity==1"+&")".repeat(9);
        assert!(evaluate(&src.replace("quantity = 1 or quantity >= 3 and title == \"a\"",&nested)).is_err());
    }
    #[test]fn typed_select_snapshot_and_static_rejections(){
        use crate::{RecordSet,GenericRecord,parse_record_schema};
        let src=r#"table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            route "/orders"
            on get {
                let selected=select orders where quantity <= 3 order by quantity desc;
                rows selected;
                let n:int=size(selected);
                if n==3 {respond "three";}
            }
        }"#;
        let schema=parse_record_schema(&["title:text".into(),"unit:int".into(),"quantity:int".into(),"total:int".into()]).unwrap();
        let snapshot=RecordSet{fields:schema.fields,rows:[(4,1),(3,3),(1,3),(2,4)].into_iter().map(|(id,n)|GenericRecord{id,values:vec![Value::Text("x".into()),Value::Int(5),Value::Int(n),Value::Int(0)]}).collect(),next_id:5};
        assert!(execute_server_handler_for_table(src,Some("orders"),&context("get")).is_err());
        let out=execute_server_handler_with_snapshot(src,Some("orders"),&context("get"),Some(snapshot.clone())).unwrap();
        assert_eq!(out.message,"three");
        assert_eq!(out.query_views[0].1.rows.iter().map(|r|r.id).collect::<Vec<_>>(),vec![1,3,4]);
        for bad in [src.replace("select orders","select inventory"),src.replace("quantity <= 3","quantity <= \"3\""),src.replace("quantity <= 3","missing <= 3"),src.replace("order by quantity","order by missing"),src.replace("rows selected;","set selected=1;"),src.replace("rows selected;","if true {rows selected;}"),src.replace("rows selected;","rows selected; rows selected;"),src.replace("size(selected)","selected"),src.replace("on get","on post")] {
            let method=if bad.contains("on post"){"post"}else{"get"};
            assert!(execute_server_handler_with_snapshot(&bad,Some("orders"),&context(method),Some(snapshot.clone())).is_err(),"{bad}");
        }
        assert!(execute_server_handler_with_snapshot(src,Some("orders"),&context("post"),Some(snapshot)).is_err());
    }
    #[test]fn table_selection_is_explicit_and_handler_scope_is_local(){
        let src=r#"table inventory=recordset("title:text","unit:int","quantity:int","total:int"){
            route "/inventory"
            on post {set field_total = field_unit * field_quantity}
        }
        table orders=recordset("title:text","unit:int","quantity:int","total:int"){
            route "/orders"
            on post {set field_total = field_unit * field_quantity + 1}
        }"#;
        assert!(execute_server_handler(src,&context("post")).is_err());
        assert!(execute_server_handler_for_table(src,Some("missing"),&context("post")).is_err());
        assert_eq!(execute_server_handler_for_table(src,Some("inventory"),&context("post")).unwrap().fields[3].1,Value::Int(15000));
        assert_eq!(execute_server_handler_for_table(src,Some("orders"),&context("post")).unwrap().fields[3].1,Value::Int(15001));
        let mixed=format!("{src} dos x=recordset(\"title:text\") crud x");
        assert!(execute_server_handler_for_table(&mixed,Some("inventory"),&context("post")).is_err());
        let duplicate=format!("{src} table inventory=recordset(\"title:text\"){{}}");
        assert!(execute_server_handler_for_table(&duplicate,Some("inventory"),&context("post")).is_err());
    }
    #[test]fn pure_functions_in_request_handlers(){
        let src=format!("fn amount(q:int,p:int)->int{{return q*p;}} {}",SRC.replace("let subtotal = field_unit * field_quantity","let subtotal = amount(field_unit,field_quantity)"));
        assert_eq!(execute_server_handler(&src,&context("post")).unwrap().fields[3].1,Value::Int(14000));
        let bad=src.replace("amount(field_unit,field_quantity)","amount(request_actor,field_quantity)");
        assert!(execute_server_handler(&bad,&context("post")).is_err());
        let bad=src.replace("amount(field_unit,field_quantity)","amount(size(records.read(\"private\")),field_quantity)");
        assert!(execute_server_handler(&bad,&context("post")).is_err());
    }
    #[test]fn typed_request_locals_enforce_initializer(){
        let typed=SRC.replace("let subtotal =", "let subtotal: int =");
        assert_eq!(execute_server_handler(&typed,&context("post")).unwrap().fields[3].1,Value::Int(14000));
        let bad=SRC.replace("let subtotal =", "let subtotal: bool =");
        assert!(execute_server_handler(&bad,&context("post")).unwrap_err().contains("Declared variable type mismatch"));
        let bad=SRC.replace("let subtotal = field_unit * field_quantity","let subtotal: text = 123");
        assert!(execute_server_handler(&bad,&context("post")).is_err());
    }
    #[test]fn untrusted_host_access_is_never_executed(){
        let src=SRC.replace("let subtotal = field_unit * field_quantity",
            "let subtotal = records.read(\"private\")");
        assert!(execute_server_handler(&src,&context("post")).is_err());
        let src=SRC.replace("set field_total = subtotal - 1000",
            "set request_actor = \"hacked\"");
        assert!(execute_server_handler(&src,&context("post")).is_err());
        let src=SRC.replace("let subtotal = field_unit * field_quantity",
            "repeat 1000 {respond \"x\"}");
        assert!(execute_server_handler(&src,&context("post")).is_err());
    }
}
