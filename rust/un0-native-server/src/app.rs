//! Native Rust UNØ application controller and DØS-backed CRUD, no Node.
use crate::dos::{Change, Data, Database};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use un0_core::server::{ServerContext, ServerOutcome, execute_server_handler_for_table, execute_server_handler_with_snapshots, validate_table_handlers_with_catalogs};
use std::{sync::Arc,collections::{BTreeSet,BTreeMap}};
use un0_core::{Expr, FieldDef, FieldKind, Statement, Value, parse, parse_record_schema};

fn error(s: &str) -> String {
    s.into()
}
fn rank(role: &str) -> i32 {
    match role {
        "viewer" => 1,
        "editor" => 2,
        "owner" => 3,
        _ => 0,
    }
}
fn into_json(value: &Value) -> Json {
    match value {
        Value::Text(s) => Json::String(s.clone()),
        Value::Int(n) => json!(n),
        Value::Bool(b) => json!(b),
        _ => Json::Null,
    }
}
fn from_json(kind: &FieldKind, value: &Json) -> Result<Value, String> {
    match kind {
        FieldKind::Text => value
            .as_str()
            .filter(|s| s.encode_utf16().count() <= 256)
            .map(|s| Value::Text(s.to_owned()))
            .ok_or_else(|| error("bad text")),
        FieldKind::Int => value
            .as_i64()
            .filter(|n| (*n as i128).abs() <= un0_core::MAX_SAFE_INTEGER)
            .map(Value::Int)
            .ok_or_else(|| error("bad integer")),
        FieldKind::Bool => value
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| error("bad bool")),
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Row {
    revision: u32,
    values: Vec<Json>,
}
#[derive(Debug, Clone)]
pub struct PublicRow {
    pub id: u32,
    pub revision: u32,
    pub values: Vec<Value>,
}
pub struct Application {
    source: Arc<String>,
    table_mode: bool,
    pub namespace: String,
    pub title: String,
    pub route: String,
    pub fields: Vec<FieldDef>,
    db: Arc<Database>,
    permissions: [String; 3],
    query_targets: BTreeSet<String>,
}
pub struct Applications {
    tables: Vec<Application>,
    db: Arc<Database>,
    #[cfg(feature="d0s-v4-lab")]
    v4:Option<BTreeMap<String,crate::page_store::RuntimeBackend>>,
    #[cfg(feature="d0s-v4-lab")]
    catalog:Option<crate::page_store::TenantRuntime>,
}
impl Applications {
    pub fn new(source:String, db:Database)->Result<Self,String>{Self::new_mode(source,db,false)}
    fn new_mode(source:String,db:Database,v4_mode:bool)->Result<Self,String>{
        let source=Arc::new(crate::project::source_body(&source,false)?);
        let program=parse(&source)?;
        let db=Arc::new(db);
        let mut tables=Vec::new();
        if program.iter().any(|s|matches!(s,Statement::Table(_,_,_))){
            if program.iter().any(|s|!matches!(s,Statement::Table(_,_,_)|Statement::Function(_))){
                return Err(error("mixed table and legacy declarations"));
            }
            let mut names=BTreeSet::new();
            let mut routes=BTreeSet::new();
            for stmt in &program{
                let Statement::Table(name,schema,body)=stmt else{continue;};
                if tables.len()>=8 || !names.insert(name) || name=="sys"{
                    return Err(error("duplicate, reserved or too many tables"));
                }
                let mut route=None;
                let mut page_seen=false;
                let mut permits=BTreeSet::new();
                for item in body{
                    match item{
                        Statement::Route(path)=>{
                            let Some(segment)=path.strip_prefix('/') else{return Err(error("invalid table route"));};
                            if route.is_some()||segment.is_empty()||segment.len()>32||
                              !segment.as_bytes()[0].is_ascii_lowercase()||
                              !segment.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_'||b==b'-')||
                              matches!(segment,"auth"|"health")||!routes.insert(path){
                                return Err(error("invalid, reserved or duplicate table route"));
                            }
                            route=Some(path);
                        }
                        Statement::Page(Expr::Literal(Value::Text(title)))=>{
                            if page_seen||title.is_empty()||title.encode_utf16().count()>128{return Err(error("invalid or duplicate table title"));}
                            page_seen=true;
                        }
                        Statement::Permit(action,_)=>{
                            if !permits.insert(action){return Err(error("duplicate table permission"));}
                        }
                        Statement::Index(_,_) if v4_mode=>{},
                        Statement::On(_,_)=>{}
                        _=>return Err(error("unsupported table declaration")),
                    }
                }
                if route.is_none()||permits.len()!=3{return Err(error("table requires route and explicit read/write/delete permissions"));}
                let mut legacy=vec![Statement::Dos(name.clone(),schema.clone()),Statement::Crud(name.clone())];
                legacy.extend(body.iter().filter(|s|!matches!(s,Statement::Index(..))).cloned());
                let table=Application::from_program(source.clone(),db.clone(),&legacy,true)?;
                if rank(&table.permissions[0])>rank(&table.permissions[1])||rank(&table.permissions[1])>rank(&table.permissions[2]){
                    return Err(error("table permission levels must be read <= write <= delete"));
                }
                tables.push(table);
            }
            // Resolve forward references only after every schema and ACL is validated.
            let catalog:BTreeMap<String,(Vec<FieldDef>,i32,i32)>=tables.iter().map(|t|
                (t.namespace.clone(),(t.fields.clone(),rank(&t.permissions[0]),rank(&t.permissions[1])))).collect();
            for table in &mut tables{
                let body=program.iter().find_map(|s|match s{
                    Statement::Table(n,_,body) if n==&table.namespace=>Some(body.as_slice()),_=>None
                }).ok_or("Missing table declaration")?;
                let allowed=catalog.iter().filter(|(_,(_,level,_))|*level<=rank(&table.permissions[0]))
                    .map(|(n,(fields,_,_))|(n.clone(),fields.clone())).collect();
                let writable=catalog.iter().filter(|(_,(_,_,level))|*level<=rank(&table.permissions[1]))
                    .map(|(n,(fields,_,_))|(n.clone(),fields.clone())).collect();
                validate_table_handlers_with_catalogs(&table.namespace,&table.fields,body,&allowed,&writable)?;
                for stmt in body{
                    if let Statement::On(method,statements)=stmt{
                        if method=="post"{
                            for s in un0_core::server::named_writes(statements)?{
                                if let Statement::InsertNamed(target,_)|Statement::UpdateNamed(target,_,_,_,_,_)|Statement::DeleteNamed(target,_,_)=s{
                                    let destination=program.iter().find_map(|t|match t{
                                        Statement::Table(name,_,body) if name==target=>Some(body),_=>None
                                    }).ok_or("Unknown insert target")?;
                                    if matches!(s,Statement::DeleteNamed(_,_,_)){
                                        let level=destination.iter().find_map(|d|match d{
                                            Statement::Permit(action,role) if action=="delete"=>Some(rank(role)),_=>None
                                        }).ok_or("Missing delete policy")?;
                                        if level>rank(&table.permissions[1]){return Err(error("Delete target permission exceeds source write permission"));}
                                    }
                                    if destination.iter().any(|d|matches!(d,Statement::On(m,b) if m=="post"&&b.iter().any(|x|matches!(x,Statement::Transaction(_)|Statement::InsertNamed(_, _)|Statement::UpdateNamed(_,_,_,_,_,_)|Statement::DeleteNamed(_,_,_))))){
                                        return Err(error("Chained named inserts denied"));
                                    }
                                }
                            }
                        }
                    }
                }
                for stmt in body{
                    if let Statement::On(method,statements)=stmt{
                        if method=="get"{
                            for s in statements{
                                if let Statement::Select(_,q)=s{table.query_targets.extend(q.dependencies().map(str::to_string));}
                            }
                        }
                    }
                }
            }
        }else{
            tables.push(Application::from_program(source,db.clone(),&program,false)?);
        }
        Ok(Self{tables,db,#[cfg(feature="d0s-v4-lab")] v4:None,#[cfg(feature="d0s-v4-lab")] catalog:None})
    }
    #[cfg(feature="d0s-v4-lab")]
    #[cfg(test)]
    pub(crate) fn new_v4(source:String,db:Database,backend:crate::page_store::RuntimeBackend)->Result<Self,String>{
        Self::new_v4_multi(source,db,vec![backend])
    }
    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn new_v4_multi(source:String,db:Database,backends:Vec<crate::page_store::RuntimeBackend>)->Result<Self,String>{
        let mut map=BTreeMap::new();
        let mut ids=BTreeSet::new();
        for backend in backends{
            backend.check_source(&source)?;
            if backend.store_ids().iter().any(|id|!ids.insert(*id)){
                return Err("lab table store identity collision".into());
            }
            if map.insert(backend.table_name().to_owned(),backend).is_some(){
                return Err("duplicate lab table backend".into());
            }
        }
        let mut apps=Self::new_mode(source,db,true)?;
        if !apps.table_mode()||apps.tables.len()!=map.len()||apps.tables.iter().any(|t|!map.contains_key(&t.namespace)||t.query_targets.iter().any(|q|q!=&t.namespace&&map.get(&t.namespace).and_then(|b|b.join_target())!=Some(q.as_str()))){
            return Err("lab table backend catalog mismatch".into());
        }
        apps.v4=Some(map);
        Ok(apps)
    }

    #[cfg(feature="d0s-v4-lab")]
    pub(crate) fn new_tenant_catalog(source:String,db:Database,backend:crate::page_store::TenantRuntime)->Result<Self,String>{
        db.require_unused_application()?;
        let mut apps=Self::new_mode(source.clone(),db,true)?;
        if !apps.table_mode()||apps.tables.iter().any(|t|t.query_targets.iter().any(|q|q!=&t.namespace&&backend.join_target(&t.namespace)!=Some(q.as_str()))){
            return Err("catalog runtime query binding mismatch".into());
        }
        backend.check_source(&source,&apps.tables.iter().map(|t|t.namespace.clone()).collect())?;
        apps.catalog=Some(backend);
        Ok(apps)
    }
    #[cfg(all(test,feature="d0s-v4-lab"))]
    pub(crate) fn into_v4_fixture(mut self)->Result<BTreeMap<String,crate::page_store::RuntimeBackend>,String>{self.v4.take().ok_or("fixture V4 absent".into())}
    pub(crate) fn catalog_ticket(&self)->Result<Option<String>,String>{
        #[cfg(feature="d0s-v4-lab")]
        if let Some(b)=&self.catalog{return b.current_ticket().map(Some);}
        Ok(None)
    }
    pub(crate) fn catalog_mode(&self)->bool{
        #[cfg(feature="d0s-v4-lab")]
        {self.catalog.is_some()}
        #[cfg(not(feature="d0s-v4-lab"))]
        {false}
    }
    pub(crate) fn change_ticket(&self,app:&Application,actor:&str,role:&str,op:&str,id:u32,rev:u32,values:Vec<Value>,ticket:Option<&str>)->Result<u32,String>{
        #[cfg(feature="d0s-v4-lab")]
        if let Some(b)=&self.catalog{
            if !self.tables.iter().any(|t|std::ptr::eq(t,app))||!matches!(op,"create"|"update"|"delete")||
                !app.authorized(role,if op=="delete"{"delete"}else{"write"})||values.len()!=app.fields.len(){
                return Err("catalog operation denied".into());
            }
            return b.change(&app.namespace,actor,role,op,id,rev,values,ticket.ok_or("catalog request ticket required")?);
        }
        if ticket.is_some(){return Err("unexpected catalog ticket".into());}
        app.change(self,actor,role,op,id,rev,values)
    }
    pub fn route(&self,path:&str)->Option<&Application>{self.tables.iter().find(|t|t.route==path)}
    pub fn first_route(&self)->&str{&self.tables[0].route}
    pub fn table_mode(&self)->bool{self.tables[0].table_mode}
    pub fn landing_route(&self,role:&str)->Option<&str>{
        self.tables.iter().find(|t|t.authorized(role,"read")).map(|t|t.route.as_str())
    }
    pub fn readable_tables<'a>(&'a self,role:&'a str)->impl Iterator<Item=&'a Application>+'a{
        self.tables.iter().filter(move |t|t.authorized(role,"read"))
    }
    pub fn paged_backend(&self)->bool{
        #[cfg(feature="d0s-v4-lab")]
        {self.v4.is_some()||self.catalog.is_some()}
        #[cfg(not(feature="d0s-v4-lab"))]
        {false}
    }
    pub fn read_view_page(&self,app:&Application,actor:&str,role:&str,query:&str,after:u32)->Result<(Vec<PublicRow>,ServerOutcome,Option<u32>),String>{
        #[cfg(feature="d0s-v4-lab")]
        if let Some(b)=&self.catalog{
            if !app.authorized(role,"read")||!self.tables.iter().any(|t|std::ptr::eq(t,app)){return Err("catalog read binding denied".into());}
            if let Some(name)=b.join_target(&app.namespace){
                let target=self.tables.iter().find(|t|t.namespace==name).ok_or("missing catalog JOIN table")?;
                if !target.authorized(role,"read")||rank(&app.permissions[0])<rank(&target.permissions[0])||!app.query_targets.contains(name){return Err("catalog JOIN read denied".into());}
            }
            let(rows,next,view)=b.read_view(&app.namespace,role,after,query)?;
            let outcome=if let Some(view)=view{
                ServerOutcome{message:String::new(),fields:app.fields.iter().map(|f|(f.name.clone(),match f.kind{FieldKind::Text=>Value::Text(String::new()),FieldKind::Int=>Value::Int(0),FieldKind::Bool=>Value::Bool(false)})).collect(),query_views:vec![view],inserts:vec![],updates:vec![],deletes:vec![]}
            }else{app.get_outcome(actor,role,query,BTreeMap::new())?};
            return Ok((rows,outcome,next));
        }
        #[cfg(feature="d0s-v4-lab")]
        if let Some(backends)=&self.v4{
            if !app.authorized(role,"read")||!self.tables.iter().any(|t|std::ptr::eq(app,t)){return Err("lab read binding mismatch".into());}
            let backend=backends.get(&app.namespace).ok_or("missing lab table backend")?;
            let (rows,next,view)=if let Some(name)=backend.join_target(){
                let target=self.tables.iter().find(|t|t.namespace==name).ok_or("missing JOIN table")?;
                if !target.authorized(role,"read")||rank(&app.permissions[0])<rank(&target.permissions[0])||!app.query_targets.iter().any(|q|q==name){
                    return Err("JOIN target read denied".into());
                }
                backend.read_join_page(backends.get(name).ok_or("missing JOIN backend")?,role,after,query)?
            }else{backend.read_page(role,after,query)?};
            // The only V4 GET handler currently allowed is SELECT followed by
            // rows. Execute that exact restricted plan against the same pin.
            // Never expose the display page as an incomplete VM snapshot.
            let outcome=if let Some(view)=view{
                ServerOutcome{message:String::new(),fields:app.fields.iter().map(|f|(f.name.clone(),match f.kind{FieldKind::Text=>Value::Text(String::new()),FieldKind::Int=>Value::Int(0),FieldKind::Bool=>Value::Bool(false)})).collect(),query_views:vec![view],inserts:vec![],updates:vec![],deletes:vec![]}
            }else{app.get_outcome(actor,role,query,BTreeMap::new())?};
            return Ok((rows,outcome,next));
        }
        if after!=0{return Err("legacy pagination unsupported".into());}
        let(rows,outcome)=self.read_view(app,actor,role,query)?;
        Ok((rows,outcome,None))
    }
    pub fn read_view(&self,app:&Application,actor:&str,role:&str,query:&str)->Result<(Vec<PublicRow>,ServerOutcome),String>{
        if !app.authorized(role,"read"){return Err(error("read denied"));}
        // Check every dependency before reading its rows. No dynamic names
        // from URL/form, no extra tables in the evaluator capability map.
        let mut targets=Vec::new();
        for name in &app.query_targets{
            let target=self.tables.iter().find(|t|&t.namespace==name).ok_or("Unknown query target")?;
            if !target.authorized(role,"read"){return Err(error("query target read denied"));}
            if target.namespace!=app.namespace{targets.push(target);}
        }
        #[cfg(feature="d0s-v4-lab")]
        if self.catalog.is_some()||self.v4.is_some(){
            if !self.tables.iter().any(|t|std::ptr::eq(app,t)){return Err("lab read binding mismatch".into());}
            let(rows,outcome,_)=self.read_view_page(app,actor,role,query,0)?;
            return Ok((rows,outcome));
        }
        let data=self.db.legacy_snapshot()?;
        let rows=app.parse_rows(&data)?;
        let mut snapshots=BTreeMap::new();
        if app.table_mode{
            snapshots.insert(app.namespace.clone(),app.record_snapshot(&rows));
            for target in targets{
                snapshots.insert(target.namespace.clone(),target.record_snapshot(&target.parse_rows(&data)?));
            }
        }
        let outcome=app.get_outcome(actor,role,query,snapshots)?;
        Ok((rows,outcome))
    }
    pub fn initialize(&self)->Result<(),String>{
        #[cfg(feature="d0s-v4-lab")]
        if self.v4.is_some()||self.catalog.is_some(){return Err("lab store must already be initialized and verified".into());}
        // One encrypted transaction: never partially register a set of schemas.
        self.db.transact_if(|data|{
            let mut changes=Vec::new();
            for table in &self.tables{
                let prefix=format!("{}/",table.namespace);
                let key=format!("{prefix}meta/schema");
                let schema=table.field_schema();
                match data.get(&key){
                    Some(existing) if existing==&schema=>{table.parse_rows(data)?;}
                    Some(_)=>return Err(error("DØS schema mismatch")),
                    None=>{
                        if data.range(prefix.clone()..).next().is_some_and(|(k,_)|k.starts_with(&prefix)){return Err(error("DØS namespace missing schema"));}
                        changes.push(Change::Put(key,schema));
                    }
                }
            }
            if changes.is_empty(){return Err("schema_already_initialized".into());}
            Ok(changes)
        }).or_else(|e|if e=="schema_already_initialized"{Ok(())}else{Err(e)})
    }
}
impl Application {
    fn from_program(source:Arc<String>, db:Arc<Database>, program:&[Statement], table_mode:bool) -> Result<Self, String> {
        let mut namespace = None;
        let mut fields = None;
        let mut title = "UNØ".to_string();
        let mut route = "/".to_string();
        let mut crud = None;
        let mut permissions = ["viewer".into(), "editor".into(), "editor".into()];
        for st in program {
            match st {
                Statement::Dos(name, Expr::RecordSchema(defs)) => {
                    if namespace.is_some() {
                        return Err(error("one DØS namespace per app"));
                    }
                    namespace = Some(name.clone());
                    fields = Some(parse_record_schema(defs)?.fields);
                }
                Statement::Crud(name) => {
                    if crud.is_some() {
                        return Err(error("duplicate crud"));
                    }
                    crud = Some(name.clone());
                }
                Statement::Route(path) => {
                    if !path.starts_with('/')
                        || path.len() > 64
                        || path.contains('?')
                        || path.contains('#')
                    {
                        return Err(error("invalid route"));
                    }
                    route = path.clone();
                }
                Statement::Page(Expr::Literal(Value::Text(text))) => {
                    title = text.clone();
                }
                Statement::Permit(action, role) => {
                    if rank(role) == 0 {
                        return Err(error("unknown role"));
                    }
                    let idx = match action.as_str() {
                        "read" => 0,
                        "write" => 1,
                        "delete" => 2,
                        _ => return Err(error("unknown permission")),
                    };
                    permissions[idx] = role.clone();
                }
                Statement::Function(_)
                | Statement::On(_, _)
                | Statement::Search(_, _)
                | Statement::Template(_)
                | Statement::Text(_) => {}
                _ => return Err(error("unsupported top-level UNØ server statement")),
            }
        }
        let namespace = namespace.ok_or("DØS required")?;
        if crud.as_deref() != Some(namespace.as_str()) {
            return Err(error("DØS CRUD mismatch"));
        }
        if namespace.len() > 32
            || !namespace
                .bytes()
                .next()
                .unwrap_or_default()
                .is_ascii_lowercase()
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(error("invalid namespace"));
        }
        Ok(Self {
            source,
            table_mode,
            namespace,
            title,
            route,
            fields: fields.ok_or("missing schema")?,
            db,
            permissions,
            query_targets:BTreeSet::new(),
        })
    }
    fn field_schema(&self) -> String {
        let defs: Vec<Json> = self
            .fields
            .iter()
            .map(|f| json!({"name":f.name,"type":f.kind.as_str()}))
            .collect();
        serde_json::to_string(&defs).expect("schema serialization")
    }
    fn selected_table(&self)->Option<&str>{
        if self.table_mode{Some(&self.namespace)}else{None}
    }
    pub fn authorized(&self, role: &str, action: &str) -> bool {
        let needed = match action {
            "read" => 0,
            "write" => 1,
            "delete" => 2,
            _ => return false,
        };
        rank(role) >= rank(&self.permissions[needed])
    }
    fn parse_rows(&self, data: &Data) -> Result<Vec<PublicRow>, String> {
        let schema_key = format!("{}/meta/schema", self.namespace);
        if data.get(&schema_key) != Some(&self.field_schema()) {
            return Err("DØS schema mismatch".into());
        }
        let prefix = format!("{}/record/", self.namespace);
        let mut rows = Vec::new();
        for (key, raw) in data.range(prefix.clone()..) {
            let Some(suffix) = key.strip_prefix(&prefix) else {
                break;
            };
            let id: u32 = suffix.parse().map_err(|_| "invalid record identifier")?;
            if id == 0 || id > 4096 {
                return Err(error("record id outside quota"));
            }
            let record: Row = serde_json::from_str(raw).map_err(|_| "invalid DØS record")?;
            if record.revision == 0
                || record.revision > 1_000_000
                || record.values.len() != self.fields.len()
            {
                return Err(error("invalid DØS record shape"));
            }
            let values = self
                .fields
                .iter()
                .zip(&record.values)
                .map(|(field, value)| from_json(&field.kind, value))
                .collect::<Result<Vec<_>, _>>()?;
            rows.push(PublicRow {
                id,
                revision: record.revision,
                values,
            });
        }
        rows.sort_by_key(|r| r.id);
        if rows.len() > 32 {
            return Err(error("record quota"));
        }
        if rows.windows(2).any(|p| p[0].id == p[1].id) {
            return Err(error("duplicate record id"));
        }
        Ok(rows)
    }
    fn record_snapshot(&self,rows:&[PublicRow])->un0_core::RecordSet{
        un0_core::RecordSet{fields:self.fields.clone(),rows:rows.iter().map(|r|un0_core::GenericRecord{id:r.id,values:r.values.clone()}).collect(),next_id:0}
    }
    fn get_outcome(&self, actor: &str, role: &str, query: &str, snapshots:BTreeMap<String,un0_core::RecordSet>) -> Result<ServerOutcome, String> {
        if !self.authorized(role,"read"){return Err(error("read denied"));}
        let ctx = ServerContext {
            method: "get".into(),
            query: query.into(),
            operation: "".into(),
            actor: actor.into(),
            role: role.into(),
            fields: self
                .fields
                .iter()
                .map(|f| {
                    (
                        f.name.clone(),
                        match f.kind {
                            FieldKind::Text => Value::Text(String::new()),
                            FieldKind::Int => Value::Int(0),
                            FieldKind::Bool => Value::Bool(false),
                        },
                    )
                })
                .collect(),
        };
        execute_server_handler_with_snapshots(&self.source,self.selected_table(), &ctx,snapshots)
    }
    pub fn change(
        &self,
        apps: &Applications,
        actor: &str,
        role: &str,
        op: &str,
        id: u32,
        revision: u32,
        values: Vec<Value>,
    ) -> Result<u32, String> {
        if !matches!(op, "create" | "update" | "delete")
            || !self.authorized(role, if op == "delete" { "delete" } else { "write" })
        {
            return Err(error("permission denied"));
        }
        if values.len() != self.fields.len() {
            return Err(error("missing form fields"));
        }
        #[cfg(feature="d0s-v4-lab")]
        if apps.catalog.is_some(){return Err("catalog request ticket required".into());}
        #[cfg(feature="d0s-v4-lab")]
        if let Some(backends)=&apps.v4{
            if !apps.tables.iter().any(|t|std::ptr::eq(self,t)){
                return Err("lab application binding mismatch".into());
            }
            let backend=backends.get(&self.namespace).ok_or("missing lab table backend")?;
            return backend.change(actor,role,op,id,revision,values);
        }
        // Direct CRUD deletion must validate persisted values, never the
        // placeholder values from the HTTP form. Keep read, rule and commit
        // under the same database lock and authorization fence.
        if op=="delete"{
            self.db.transact_if(|data|{
                let rows=self.parse_rows(data)?;
                let row=rows.iter().find(|r|r.id==id).ok_or("record not found")?;
                if row.revision!=revision{return Err(error("stale revision"));}
                let ctx=ServerContext{method:"post".into(),query:"".into(),operation:"delete".into(),actor:actor.into(),role:role.into(),fields:self.fields.iter().zip(row.values.clone()).map(|(f,v)|(f.name.clone(),v)).collect()};
                let checked=execute_server_handler_for_table(&self.source,self.selected_table(),&ctx)?;
                if !checked.inserts.is_empty()||!checked.updates.is_empty()||!checked.deletes.is_empty(){return Err(error("Unexpected delete side effects"));}
                let (_,changes)=self.plan_change(data,actor,"delete",id,revision,&[])?;
                Ok(changes)
            })?;
            return Ok(id);
        }
        let ctx = ServerContext {
            method: "post".into(),
            query: "".into(),
            operation: op.into(),
            actor: actor.into(),
            role: role.into(),
            fields: self
                .fields
                .iter()
                .zip(values)
                .map(|(f, v)| (f.name.clone(), v))
                .collect(),
        };
        let result = execute_server_handler_for_table(&self.source,self.selected_table(), &ctx)?;
        let typed = result
            .fields
            .iter()
            .map(|(_, v)| into_json(v))
            .collect::<Vec<_>>();
        let named_count=result.inserts.len()+result.updates.len()+result.deletes.len();
        if named_count>3||(named_count>0&&(!self.table_mode||op!="create")){return Err(error("Invalid named write intent"));}
        let mut targets=BTreeSet::new();
        for name in result.inserts.iter().map(|i|&i.table).chain(result.updates.iter().map(|i|&i.table)).chain(result.deletes.iter().map(|i|&i.table)){
            if name==&self.namespace||!targets.insert(name){return Err(error("Duplicate named write target"));}
        }
        let mut additional=Vec::new();
        for intent in &result.inserts{
            let dest=apps.tables.iter().find(|t|t.namespace==intent.table).ok_or("Unknown insert target")?;
            if dest.namespace==self.namespace||!dest.authorized(role,"write")||rank(&dest.permissions[1])>rank(&self.permissions[1]){
                return Err(error("Insert target write denied"));
            }
            let values=dest.fields.iter().map(|f|{
                let v=intent.fields.iter().find(|(n,_)|n==&f.name).ok_or("Missing insert field")?;
                Ok((f.name.clone(),v.1.clone()))
            }).collect::<Result<Vec<_>,String>>()?;
            let ctx=ServerContext{method:"post".into(),query:"".into(),operation:"create".into(),actor:actor.into(),role:role.into(),fields:values};
            let checked=execute_server_handler_for_table(&dest.source,dest.selected_table(),&ctx)?;
            if !checked.inserts.is_empty()||!checked.updates.is_empty()||!checked.deletes.is_empty(){return Err(error("Chained named writes denied"));}
            additional.push((dest,checked.fields.iter().map(|(_,v)|into_json(v)).collect::<Vec<_>>()));
        }
        let mut created_id=0u32;
        self.db.transact_if(|data|{
            let (target,mut operations)=self.plan_change(data,actor,op,id,revision,&typed)?;
            created_id=target;
            for (dest,values) in &additional{
                let (_,extra)=dest.plan_change(data,actor,"create",0,0,values)?;
                operations.extend(extra);
            }
            for intent in &result.updates{
                let dest=apps.tables.iter().find(|t|t.namespace==intent.table).ok_or("Unknown update target")?;
                if dest.namespace==self.namespace||!dest.authorized(role,"write")||rank(&dest.permissions[1])>rank(&self.permissions[1]){
                    return Err(error("Update target write denied"));
                }
                let key=dest.fields.iter().position(|f|f.name==intent.key).ok_or("Unknown update key")?;
                let column=dest.fields.iter().position(|f|f.name==intent.column&&f.kind==FieldKind::Int).ok_or("Unknown update column")?;
                let rows=dest.parse_rows(data)?;
                let mut matched=rows.iter().filter(|r|r.values[key]==intent.value);
                let row=matched.next().ok_or("business_rule:update target not found")?;
                if matched.next().is_some(){return Err(error("business_rule:update target ambiguous"));}
                let mut values=row.values.clone();
                let Value::Int(old)=values[column] else{return Err(error("Invalid update value"));};
                let n=match intent.op.as_str(){
                    "+"=>old as i128+intent.delta as i128,
                    "-"=>old as i128-intent.delta as i128,
                    _=>return Err(error("Invalid update operator")),
                };
                if n.abs()>un0_core::MAX_SAFE_INTEGER{return Err(error("business_rule:update integer overflow"));}
                values[column]=Value::Int(n as i64);
                let ctx=ServerContext{method:"post".into(),query:"".into(),operation:"update".into(),actor:actor.into(),role:role.into(),fields:dest.fields.iter().zip(values).map(|(f,v)|(f.name.clone(),v)).collect()};
                let checked=execute_server_handler_for_table(&dest.source,dest.selected_table(),&ctx)?;
                if !checked.inserts.is_empty()||!checked.updates.is_empty()||!checked.deletes.is_empty(){return Err(error("Chained named writes denied"));}
                let typed=checked.fields.iter().map(|(_,v)|into_json(v)).collect::<Vec<_>>();
                let (_,extra)=dest.plan_change(data,actor,"update",row.id,row.revision,&typed)?;
                operations.extend(extra);
            }
            for intent in &result.deletes{
                let dest=apps.tables.iter().find(|t|t.namespace==intent.table).ok_or("Unknown delete target")?;
                if dest.namespace==self.namespace||!dest.authorized(role,"delete")||rank(&dest.permissions[2])>rank(&self.permissions[1]){
                    return Err(error("Delete target permission denied"));
                }
                let key=dest.fields.iter().position(|f|f.name==intent.key).ok_or("Unknown delete key")?;
                let rows=dest.parse_rows(data)?;
                let mut matched=rows.iter().filter(|r|r.values[key]==intent.value);
                let row=matched.next().ok_or("business_rule:delete target not found")?;
                if matched.next().is_some(){return Err(error("business_rule:delete target ambiguous"));}
                let ctx=ServerContext{method:"post".into(),query:"".into(),operation:"delete".into(),actor:actor.into(),role:role.into(),fields:dest.fields.iter().zip(row.values.clone()).map(|(f,v)|(f.name.clone(),v)).collect()};
                let checked=execute_server_handler_for_table(&dest.source,dest.selected_table(),&ctx)?;
                if !checked.inserts.is_empty()||!checked.updates.is_empty()||!checked.deletes.is_empty(){return Err(error("Chained named writes denied"));}
                let (_,extra)=dest.plan_change(data,actor,"delete",row.id,row.revision,&[])?;
                operations.extend(extra);
            }
            Ok(operations)
        })?;
        Ok(created_id)
    }
    fn plan_change(&self,data:&Data,actor:&str,op:&str,id:u32,revision:u32,typed:&[Json])->Result<(u32,Vec<Change>),String>{
        let prefix = format!("{}/record/", self.namespace);
        let next_key = format!("{}/meta/next", self.namespace);
        let audit_key = format!("{}/meta/audit", self.namespace);
            let rows = self.parse_rows(data)?;
            let mut operations = Vec::new();
            let (target, rev) = match op {
                "create" => {
                    if rows.len() >= 32 {
                        return Err(error("record quota"));
                    }
                    let next = match data.get(&next_key) {
                        Some(raw) => raw.parse::<u32>().map_err(|_| "invalid next id")?,
                        None => rows.last().map(|r| r.id + 1).unwrap_or(1),
                    };
                    if next == 0 || next > 4096 || rows.iter().any(|r| r.id == next) {
                        return Err(error("record id quota"));
                    }
                    operations.push(Change::Put(next_key.clone(), (next + 1).to_string()));
                    (next, 1)
                }
                "update" | "delete" => {
                    let row = rows.iter().find(|r| r.id == id).ok_or("record not found")?;
                    if revision != row.revision {
                        return Err(error("stale revision"));
                    }
                    if row.revision >= 1_000_000 {
                        return Err(error("revision limit"));
                    }
                    (
                        id,
                        if op == "delete" {
                            revision
                        } else {
                            revision + 1
                        },
                    )
                }
                _ => return Err(error("operation invalid")),
            };
            let rk = format!("{prefix}{target}");
            if op == "delete" {
                operations.push(Change::Delete(rk));
            } else {
                operations.push(Change::Put(
                    rk,
                    serde_json::to_string(&Row {
                        revision: rev,
                        values: typed.to_vec(),
                    })
                    .map_err(|_| "record serialization")?,
                ));
            }
            let seq = data
                .get(&audit_key)
                .map(|raw| raw.parse::<u32>())
                .transpose()
                .map_err(|_| "invalid audit number")?
                .unwrap_or(0)
                + 1;
            if seq > 1_000_000 {
                return Err(error("audit quota"));
            }
            operations.push(Change::Put(audit_key.clone(), seq.to_string()));
            operations.push(Change::Put(
                format!("{}/audit/{}", self.namespace, ((seq - 1) % 32) + 1),
                json!({"sequence":seq,"action":op,"id":target,"revision":rev,
                "actor":actor,"timestamp_unix":std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()})
                .to_string(),
            ));
            Ok((target,operations))
    }
}
