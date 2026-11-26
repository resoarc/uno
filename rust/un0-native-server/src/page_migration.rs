//! Isolated legacy migration experiment. No production publication or cutover.
use super::un0_adapter::Adapter;
#[cfg(test)]
use super::un0_adapter::Op;
use super::*;
use crate::dos::{Data, Database};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRow {
    revision: u64,
    values: Vec<Scalar>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyAudit {
    sequence: u64,
    action: String,
    id: u64,
    revision: u64,
    actor: String,
    timestamp_unix: u64,
}

struct ImportPlan {
    namespace: String,
    schema: Schema,
    rows: Vec<Row>,
    next: u64,
    snapshot: Data,
    digest: String,
    source_head: Option<crate::witness::State>,
    source_witnessed: bool,
}
fn number(s: &str, max: u64) -> Result<u64> {
    let n: u64 = s.parse().map_err(|_| "invalid legacy number")?;
    if n.to_string() != s || n == 0 || n > max {
        return Err("legacy number outside quota".into());
    }
    Ok(n)
}
fn parse_snapshot(snapshot: Data, namespace: &str, schema: Schema) -> Result<ImportPlan> {
    check_schema(&schema)?;
    if namespace.is_empty()
        || namespace.len() > 32
        || namespace == "sys"
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid legacy namespace".into());
    }
    let prefix = format!("{namespace}/");
    let defs: Vec<_> = schema.fields.iter().map(|f| serde_json::json!({
        "name": f.name, "type": match f.kind {Kind::Int=>"int", Kind::Text=>"text", Kind::Bool=>"bool"}
    })).collect();
    let expected = encode(&defs)?;
    if snapshot.get(&format!("{prefix}meta/schema")) != Some(&expected) {
        return Err("legacy schema mismatch".into());
    }
    let mut rows = Vec::new();
    let mut audits = BTreeMap::new();
    let mut next = None;
    let mut audit_seq = None;
    for (k, v) in &snapshot {
        if k == "sys/native_witness_v1" {
            continue;
        }
        let suffix = k
            .strip_prefix(&prefix)
            .ok_or("unsupported legacy namespace")?;
        match suffix {
            "meta/schema" => (),
            "meta/next" => next = Some(number(v, 4097)?),
            "meta/audit" => audit_seq = Some(number(v, 1_000_000)?),
            _ if suffix.starts_with("record/") => {
                let id = number(&suffix[7..], 4096)?;
                let legacy: LegacyRow =
                    serde_json::from_str(v).map_err(|_| "invalid legacy row")?;
                if legacy.revision > 1_000_000 {
                    return Err("legacy revision quota".into());
                }
                let row = Row {
                    id,
                    revision: legacy.revision,
                    values: legacy.values,
                };
                check_row(&schema, &row)?;
                rows.push(row);
            }
            _ if suffix.starts_with("audit/") => {
                let slot = number(&suffix[6..], 32)?;
                let a: LegacyAudit = serde_json::from_str(v).map_err(|_| "invalid legacy audit")?;
                if a.sequence == 0
                    || a.sequence > 1_000_000
                    || (a.sequence - 1) % 32 + 1 != slot
                    || !matches!(a.action.as_str(), "create" | "update" | "delete")
                    || a.id == 0
                    || a.id > 4096
                    || a.revision == 0
                    || a.revision > 1_000_000
                    || a.actor.is_empty()
                {
                    return Err("invalid legacy audit entry".into());
                }
                let _ = a.timestamp_unix;
                if audits.insert(a.sequence, a.id).is_some() {
                    return Err("duplicate audit sequence".into());
                }
            }
            _ => return Err("unknown legacy key".into()),
        }
    }
    rows.sort_by_key(|r| r.id);
    if rows.len() > 32 {
        return Err("legacy row quota".into());
    }
    let last = rows.last().map_or(0, |r| r.id);
    let seq = audit_seq.unwrap_or(0);
    if audits.len() as u64 != seq.min(32)
        || audits.keys().copied().ne((seq - seq.min(32) + 1)..=seq)
    {
        return Err("incomplete legacy audit ring".into());
    }
    let historical = audits.values().copied().max().unwrap_or(0).max(last);
    // Never infer high-water from surviving records if prior writes are known.
    let next = match next {
        Some(n) if n > historical => n,
        None if historical == 0 && seq == 0 => 1,
        _ => return Err("missing or invalid legacy allocator".into()),
    };
    let digest = hash(encode(&snapshot)?.as_bytes());
    Ok(ImportPlan {
        namespace: namespace.into(),
        schema,
        rows,
        next,
        snapshot,
        digest,
        source_head: None,
        source_witnessed: false,
    })
}
impl ImportPlan {
    fn from_db(db: &Database, namespace: &str, schema: Schema) -> Result<Self> {
        let (data, head, witnessed) = db.migration_snapshot()?;
        let mut plan = parse_snapshot(data, namespace, schema)?;
        plan.source_head = Some(head);
        plan.source_witnessed = witnessed;
        Ok(plan)
    }
    /// All legacy tables are derived from one authenticated DB head.
    /// Each evidence root retains the entire legacy snapshot, so a write
    /// to any namespace invalidates every candidate.
    fn from_db_set(db:&Database,schemas:&BTreeMap<String,Schema>)->Result<BTreeMap<String,Self>>{
        if schemas.is_empty()||schemas.len()>8{return Err("legacy migration table count".into());}
        let (data,head,witnessed)=db.migration_snapshot()?;
        let mut parts:BTreeMap<String,Data>=schemas.keys().map(|n|(n.clone(),Data::new())).collect();
        for(k,v) in &data{
            if k=="sys/native_witness_v1"{continue;}
            let (namespace,_)=k.split_once('/').ok_or("unknown legacy key")?;
            let part=parts.get_mut(namespace).ok_or("unmapped legacy namespace")?;
            part.insert(k.clone(),v.clone());
        }
        let digest=hash(encode(&data)?.as_bytes());
        let mut plans=BTreeMap::new();
        for(name,part) in parts{
            let schema=schemas.get(&name).ok_or("missing migration schema")?.clone();
            let mut plan=parse_snapshot(part,&name,schema)?;
            plan.snapshot=data.clone();
            plan.digest=digest.clone();
            plan.source_head=Some(head.clone());
            plan.source_witnessed=witnessed;
            plans.insert(name,plan);
        }
        Ok(plans)
    }
    // Both roots are unpublished, separately encrypted; no migration may mutate the source.
    fn stage(&self, target: &BTreeStore, evidence: &BTreeStore) -> Result<(Pin, Pin)> {
        self.stage_bound(target, evidence, None)
    }
    fn stage_bound(
        &self,
        target: &BTreeStore,
        evidence: &BTreeStore,
        adapter: Option<&Adapter>,
    ) -> Result<(Pin, Pin)> {
        if target.objects.store == evidence.objects.store {
            return Err("migration evidence must use separate store identity".into());
        }
        let t = Indexed { store: target };
        let p0 = target.genesis()?;
        let mut init = t.init_plan(&p0, &self.schema)?;
        if let Some(a) = adapter {
            init.push(a.migration_metadata(&self.namespace, &self.schema, self.next)?);
        }
        let mut p = target.stage(&p0, init)?;
        let mut writes = Vec::new();
        for row in &self.rows {
            let mut row_writes = vec![Mutation::Put(row_key(row.id), encode(row)?)];
            row_writes.extend(
                entries(&self.schema, row)
                    .into_iter()
                    .map(|(k, v)| Mutation::Put(k, v)),
            );
            if writes.len() + row_writes.len() > 64 {
                p = target.stage(&p, std::mem::take(&mut writes))?;
            }
            writes.extend(row_writes);
        }
        if !writes.is_empty() {
            p = target.stage(&p, writes)?;
        }
        let expected_indexes = self.rows.len() * index_count(&self.schema);
        if self.audit(&t, &p, adapter)? != (self.rows.len(), expected_indexes) {
            return Err("migration target audit mismatch".into());
        }
        for row in &self.rows {
            if t.row(&p, &self.schema, row.id)?.as_ref() != Some(row) {
                return Err("migration row mismatch".into());
            }
        }
        let mut e = evidence.genesis()?;
        let manifest = serde_json::json!({"source_digest":self.digest,"next":self.next,"source_head":self.source_head,"source_witnessed":self.source_witnessed,
            "target_generation":p.generation,"target_digest":p.digest,"source_entries":self.snapshot.len()});
        let mut changes = vec![Mutation::Put("migration/v1".into(), encode(&manifest)?)];
        for (k, v) in &self.snapshot {
            if changes.len() == 64 {
                e = evidence.stage(&e, std::mem::take(&mut changes))?;
            }
            changes.push(Mutation::Put(format!("source/{k}"), v.clone()));
        }
        if !changes.is_empty() {
            e = evidence.stage(&e, changes)?;
        }
        self.verify_bound(target, &p, evidence, &e, adapter)?;
        Ok((p, e))
    }
    fn audit(&self, t: &Indexed<'_>, p: &Pin, adapter: Option<&Adapter>) -> Result<(usize, usize)> {
        match adapter {
            Some(a) => a.migration_audit(t, p, self.next),
            None => t.audit(p),
        }
    }
    fn verify(&self, target: &BTreeStore, p: &Pin, evidence: &BTreeStore, e: &Pin) -> Result<()> {
        self.verify_bound(target, p, evidence, e, None)
    }
    fn verify_bound(
        &self,
        target: &BTreeStore,
        p: &Pin,
        evidence: &BTreeStore,
        e: &Pin,
        adapter: Option<&Adapter>,
    ) -> Result<()> {
        target.verify_all(p)?;
        evidence.verify_all(e)?;
        let t = Indexed { store: target };
        if t.schema(p)? != self.schema
            || self.audit(&t, p, adapter)?
                != (self.rows.len(), self.rows.len() * index_count(&self.schema))
        {
            return Err("migration verification mismatch".into());
        }
        for row in &self.rows {
            if t.row(p, &self.schema, row.id)?.as_ref() != Some(row) {
                return Err("migration row mismatch".into());
            }
        }
        let expected = serde_json::json!({"source_digest":self.digest,"next":self.next,"source_head":self.source_head,"source_witnessed":self.source_witnessed,
            "target_generation":p.generation,"target_digest":p.digest,"source_entries":self.snapshot.len()});
        if evidence.get(e, "migration/v1")?.as_deref() != Some(encode(&expected)?.as_str()) {
            return Err("migration evidence binding mismatch".into());
        }
        if evidence.root(e)?.map(|r| r.count) != Some(self.snapshot.len() + 1) {
            return Err("migration evidence count".into());
        }
        for (k, v) in &self.snapshot {
            if evidence.get(e, &format!("source/{k}"))?.as_ref() != Some(v) {
                return Err("migration source evidence mismatch".into());
            }
        }
        Ok(())
    }
    // Data-shape preflight only. The caller must separately verify a signed
    // live catalog pin and preserve its audit history before any activation.
    // No audit keys are synthesized and no legacy DB is written here.
    fn reverse_row_projection(&self,target:&BTreeStore,current:&Pin,adapter:&Adapter)->Result<Data>{
        let t=Indexed{store:target};
        let (namespace,next)=adapter.evolution_binding(&t,current)?;
        if namespace!=self.namespace||adapter.evolution_schema()!=self.schema||next<self.next||next>4097{
            return Err("legacy reverse schema or allocator incompatible".into());
        }
        let (count,_)=adapter.migration_audit(&t,current,next)?;
        if count>32{return Err("legacy reverse row quota".into());}
        let prefix=format!("{namespace}/");
        let schema_key=format!("{prefix}meta/schema");
        let mut data=Data::new();
        data.insert(schema_key.clone(),self.snapshot.get(&schema_key).ok_or("missing original legacy schema")?.clone());
        data.insert(format!("{prefix}meta/next"),next.to_string());
        target.scan_each(current,|k,v|{
            if !k.starts_with("row/"){return Ok(());}
            let row:Row=decode(v)?;
            check_row(&self.schema,&row)?;
            if k!=row_key(row.id)||row.id>4096||row.id>=next||row.revision>1_000_000{
                return Err("legacy reverse row identity or revision quota".into());
            }
            if let Some(old)=self.rows.iter().find(|r|r.id==row.id){
                if row.revision<old.revision||(row.revision==old.revision&&row.values!=old.values){
                    return Err("legacy reverse revision regression".into());
                }
            }else if row.id<self.next{
                return Err("legacy reverse reused historical ID".into());
            }
            let value=encode(&serde_json::json!({"revision":row.revision,"values":row.values}))?;
            let restored:LegacyRow=serde_json::from_str(&value).map_err(|_|"legacy reverse row decode")?;
            if restored.revision!=row.revision||restored.values!=row.values{
                return Err("legacy reverse row roundtrip".into());
            }
            if data.insert(format!("{prefix}record/{}",row.id),value).is_some(){
                return Err("legacy reverse duplicate row".into());
            }
            Ok(())
        })?;
        if data.len()!=count+2{return Err("legacy reverse row count mismatch".into());}
        Ok(data)
    }
    // Build a legacy-compatible ring and a complete retained-history candidate.
    // The caller must retain and authenticate the original evidence and catalog
    // archives before activation; neither output is written to a live database.
    fn reverse_audit_projection(&self,mut rows:Data,deltas:&[super::page_tenant_tx::LegacyAuditDelta])->Result<(Data,Data)>{
        let prefix=format!("{}/",self.namespace);
        let audit_prefix=format!("{prefix}audit/");
        let seq_key=format!("{prefix}meta/audit");
        let mut seq=self.snapshot.get(&seq_key).map(|s|number(s,1_000_000)).transpose()?.unwrap_or(0);
        let mut archive=Data::new();
        for(k,v) in &self.snapshot{
            if k.starts_with(&audit_prefix){
                let a:LegacyAudit=serde_json::from_str(v).map_err(|_|"reverse original audit decode")?;
                archive.insert(format!("{prefix}history/{:016x}",a.sequence),v.clone());
                rows.insert(k.clone(),v.clone());
            }
        }
        let mut revisions:BTreeMap<u64,u64>=self.rows.iter().map(|r|(r.id,r.revision)).collect();
        let mut next=self.next;
        let mut generation=0;
        for d in deltas.iter().filter(|d|d.table==self.namespace){
            if d.generation<=generation||d.timestamp_unix==0||d.actor.is_empty()||d.id==0||d.id>4096||d.revision==0||d.revision>1_000_000{
                return Err("reverse audit delta identity".into());
            }
            generation=d.generation;
            match d.action{
                "create" if d.id==next&&d.revision==1&&!revisions.contains_key(&d.id)=>{
                    revisions.insert(d.id,1);next+=1;
                },
                "update" if revisions.get(&d.id).and_then(|n|n.checked_add(1))==Some(d.revision)=>{
                    revisions.insert(d.id,d.revision);
                },
                "delete" if revisions.get(&d.id)==Some(&d.revision)&&d.revision<1_000_000=>{
                    revisions.remove(&d.id);
                },
                _=>return Err("reverse audit operation sequence mismatch".into()),
            }
            seq=seq.checked_add(1).filter(|n|*n<=1_000_000).ok_or("reverse audit sequence quota")?;
            let raw=encode(&serde_json::json!({"sequence":seq,"action":d.action,"id":d.id,"revision":d.revision,"actor":d.actor,"timestamp_unix":d.timestamp_unix}))?;
            if archive.insert(format!("{prefix}history/{seq:016x}"),raw.clone()).is_some(){
                return Err("reverse audit duplicate sequence".into());
            }
            rows.insert(format!("{audit_prefix}{}",(seq-1)%32+1),raw);
        }
        if seq>0{rows.insert(seq_key,seq.to_string());}
        let checked=parse_snapshot(rows.clone(),&self.namespace,self.schema.clone())?;
        if checked.next!=next||checked.rows.iter().map(|r|(r.id,r.revision)).collect::<BTreeMap<_,_>>()!=revisions{
            return Err("reverse audit terminal state mismatch".into());
        }
        Ok((rows,archive))
    }
    fn source_unchanged(&self, db: &Database) -> Result<bool> {
        let (data, head, witnessed) = db.migration_snapshot()?;
        Ok(self.source_head.as_ref() == Some(&head)
            && self.source_witnessed == witnessed
            && hash(encode(&data)?.as_bytes()) == self.digest)
    }
}
#[test]
fn reverse_audit_ring_preserves_evicted_records(){
    use super::page_tenant_tx::LegacyAuditDelta;
    let schema=Schema{composite:vec![],fields:vec![Field{name:"quantity".into(),kind:Kind::Int,indexed:true}]};
    let mut original=Data::new();
    original.insert("inventory/meta/schema".into(),r#"[{"name":"quantity","type":"int"}]"#.into());
    original.insert("inventory/meta/next".into(),"2".into());
    original.insert("inventory/meta/audit".into(),"32".into());
    original.insert("inventory/record/1".into(),r#"{"revision":32,"values":[32]}"#.into());
    for n in 1..=32u64{
        original.insert(format!("inventory/audit/{n}"),serde_json::json!({"sequence":n,"action":if n==1{"create"}else{"update"},"id":1,"revision":n,"actor":"original","timestamp_unix":100+n}).to_string());
    }
    let plan=parse_snapshot(original.clone(),"inventory",schema.clone()).unwrap();
    let mut rows=Data::new();
    rows.insert("inventory/meta/schema".into(),original["inventory/meta/schema"].clone());
    rows.insert("inventory/meta/next".into(),"3".into());
    rows.insert("inventory/record/2".into(),r#"{"revision":1,"values":[9]}"#.into());
    let ds=vec![
        LegacyAuditDelta{generation:2,table:"inventory".into(),action:"update",id:1,revision:33,actor:"alice".into(),timestamp_unix:201},
        LegacyAuditDelta{generation:3,table:"inventory".into(),action:"create",id:2,revision:1,actor:"alice".into(),timestamp_unix:202},
        LegacyAuditDelta{generation:4,table:"inventory".into(),action:"delete",id:1,revision:33,actor:"alice".into(),timestamp_unix:203}
    ];
    let (legacy,archive)=plan.reverse_audit_projection(rows.clone(),&ds).unwrap();
    assert_eq!(legacy["inventory/meta/audit"],"35");
    assert_eq!(archive.len(),35);
    assert_eq!(archive["inventory/history/0000000000000001"],original["inventory/audit/1"]);
    assert_eq!(archive["inventory/history/0000000000000023"],legacy["inventory/audit/3"]);
    assert_eq!(legacy.keys().filter(|k|k.starts_with("inventory/audit/")).count(),32);
    assert!(plan.reverse_audit_projection(rows.clone(),&ds[..2]).is_err());
    let mut wrong=ds.clone();wrong[1].generation=2;
    assert!(plan.reverse_audit_projection(rows.clone(),&wrong).is_err());
    let mut wrong=ds.clone();wrong[0].timestamp_unix=0;
    assert!(plan.reverse_audit_projection(rows.clone(),&wrong).is_err());
    let mut wrong=ds.clone();wrong[2].revision=32;
    assert!(plan.reverse_audit_projection(rows,&wrong).is_err());
    println!("D0S_REVERSE_LEGACY_AUDIT_RING_WRAP_FULL_RETAINED_HISTORY_PASS");
}
#[test]
fn legacy_multi_table_import_same_head_evidence_and_cross_table_aba(){
    let root=std::env::temp_dir().join(format!("un0-multi-import-{:016x}",rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    let _cleanup=Cleanup(root.clone());
    let path=root.join("legacy.d0s");
    Database::init(&path,&[43;32]).unwrap();
    let db=Database::from_secret(path.clone(),&[43;32]).unwrap();
    let schema=Schema{composite:vec![],fields:vec![Field{name:"quantity".into(),kind:Kind::Int,indexed:true}]};
    let mut schemas=BTreeMap::from([("inventory".into(),schema.clone()),("orders".into(),schema.clone())]);
    let mut changes=vec![];
    for(name,id,revision,next) in [("inventory",2u64,3u64,8u64),("orders",5,2,11)]{
        let mut put=|suffix:&str,value:String|changes.push(crate::dos::Change::Put(format!("{name}/{suffix}"),value));
        put("meta/schema",r#"[{"name":"quantity","type":"int"}]"#.into());
        put("meta/next",next.to_string());
        put("meta/audit",revision.to_string());
        put(&format!("record/{id}"),serde_json::json!({"revision":revision,"values":[id as i64]}).to_string());
        for seq in 1..=revision{
            put(&format!("audit/{seq}"),serde_json::json!({"sequence":seq,"action":if seq==1{"create"}else{"update"},"id":id,"revision":seq,"actor":"fixture","timestamp_unix":100+seq}).to_string());
        }
    }
    db.transact(changes).unwrap();
    let before=fs::read(&path).unwrap();
    let plans=ImportPlan::from_db_set(&db,&schemas).unwrap();
    assert_eq!(plans.len(),2);
    let i=&plans["inventory"];let o=&plans["orders"];
    assert_eq!(i.source_head,o.source_head);
    assert_eq!(i.digest,o.digest);
    assert_eq!(i.next,8);assert_eq!(o.next,11);
    assert_eq!((i.rows[0].id,i.rows[0].revision),(2,3));
    assert_eq!((o.rows[0].id,o.rows[0].revision),(5,2));
    assert!(i.snapshot.contains_key("orders/audit/2"));
    assert!(o.snapshot.contains_key("inventory/audit/3"));
    for(name,plan) in &plans{
        let tp=root.join(format!("{name}-target"));let ep=root.join(format!("{name}-evidence"));
        fs::create_dir(&tp).unwrap();fs::create_dir(&ep).unwrap();
        let seed=if name=="inventory"{51}else{61};
        let t=BTreeStore::open(&tp,[seed;16],&[seed+1;32]).unwrap();
        let e=BTreeStore::open(&ep,[seed+2;16],&[seed+3;32]).unwrap();
        let(p,ev)=plan.stage(&t,&e).unwrap();
        plan.verify(&t,&p,&e,&ev).unwrap();
        assert_eq!(Indexed{store:&t}.row(&p,&plan.schema,plan.rows[0].id).unwrap().as_ref(),Some(&plan.rows[0]));
        assert!(plan.source_unchanged(&db).unwrap());
    }
    assert_eq!(before,fs::read(&path).unwrap());
    schemas.remove("orders");
    assert!(ImportPlan::from_db_set(&db,&schemas).is_err());
    schemas.insert("orders".into(),schema.clone());
    schemas.insert("missing".into(),schema);
    assert!(ImportPlan::from_db_set(&db,&schemas).is_err());
    let old=db.snapshot().unwrap()["orders/record/5"].clone();
    db.transact(vec![crate::dos::Change::Put("orders/record/5".into(),r#"{"revision":2,"values":[99]}"#.into())]).unwrap();
    assert!(!i.source_unchanged(&db).unwrap());
    assert!(!o.source_unchanged(&db).unwrap());
    db.transact(vec![crate::dos::Change::Put("orders/record/5".into(),old)]).unwrap();
    assert!(!i.source_unchanged(&db).unwrap());assert!(!o.source_unchanged(&db).unwrap());
    println!("D0S_LEGACY_MULTI_TABLE_SAME_HEAD_FULL_EVIDENCE_CROSS_TABLE_ABA_PASS");
}
#[test]
fn legacy_migration_preserves_rows_revisions_deleted_highwater_and_audit() {
    let root = std::env::temp_dir().join(format!("un0-migrate-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let path = root.join("legacy.d0s");
    Database::init(&path, &[12; 32]).unwrap();
    let db = Database::from_secret(path.clone(), &[12; 32]).unwrap();
    let schema = Schema {
        composite: vec![],
        fields: vec![Field {
            name: "quantity".into(),
            kind: Kind::Int,
            indexed: true,
        }],
    };
    let mut data = Data::new();
    data.insert(
        "inventory/meta/schema".into(),
        r#"[{"name":"quantity","type":"int"}]"#.into(),
    );
    data.insert("inventory/meta/next".into(), "4".into());
    data.insert("inventory/meta/audit".into(), "5".into());
    data.insert(
        "inventory/record/1".into(),
        r#"{"revision":2,"values":[-5]}"#.into(),
    );
    data.insert(
        "inventory/record/2".into(),
        r#"{"revision":1,"values":[8]}"#.into(),
    );
    for (seq, action, id, rev) in [
        (1, "create", 1, 1),
        (2, "create", 2, 1),
        (3, "create", 3, 1),
        (4, "update", 1, 2),
        (5, "delete", 3, 1),
    ] {
        data.insert(format!("inventory/audit/{seq}"),serde_json::json!({"sequence":seq,"action":action,"id":id,"revision":rev,"actor":"owner","timestamp_unix":100+seq}).to_string());
    }
    db.transact(
        data.iter()
            .map(|(k, v)| crate::dos::Change::Put(k.clone(), v.clone()))
            .collect(),
    )
    .unwrap();
    let before = fs::read(&path).unwrap();
    let plan = ImportPlan::from_db(&db, "inventory", schema.clone()).unwrap();
    assert_eq!(plan.next, 4);
    assert_eq!(plan.rows[0].revision, 2);
    let target_path = root.join("target");
    let evidence_path = root.join("evidence");
    fs::create_dir(&target_path).unwrap();
    fs::create_dir(&evidence_path).unwrap();
    let target = BTreeStore::open(&target_path, [21; 16], &[22; 32]).unwrap();
    let evidence = BTreeStore::open(&evidence_path, [31; 16], &[32; 32]).unwrap();
    let (p, e) = plan.stage(&target, &evidence).unwrap();
    drop(target);
    drop(evidence);
    let target = BTreeStore::open(&target_path, [21; 16], &[22; 32]).unwrap();
    let evidence = BTreeStore::open(&evidence_path, [31; 16], &[32; 32]).unwrap();
    plan.verify(&target, &p, &evidence, &e).unwrap();
    assert!(plan.source_unchanged(&db).unwrap());
    assert_eq!(fs::read(&path).unwrap(), before);
    let t = Indexed { store: &target };
    assert_eq!(
        t.query(&p, "quantity", Some(&Scalar::Int(-5)), None, true, 10, None)
            .unwrap()
            .0[0]
            .revision,
        2
    );
    let mut broken = data.clone();
    broken.insert("inventory/meta/next".into(), "3".into());
    assert!(parse_snapshot(broken, "inventory", schema.clone()).is_err());
    let mut broken = data.clone();
    broken.remove("inventory/audit/3");
    assert!(parse_snapshot(broken, "inventory", schema.clone()).is_err());
    let mut broken = data.clone();
    broken.insert(
        "inventory/record/01".into(),
        r#"{"revision":1,"values":[2]}"#.into(),
    );
    assert!(parse_snapshot(broken, "inventory", schema.clone()).is_err());
    let mut broken = data.clone();
    broken.insert(
        "inventory/record/1".into(),
        r#"{"revision":2,"values":["bad"]}"#.into(),
    );
    assert!(parse_snapshot(broken, "inventory", schema.clone()).is_err());
    db.transact(vec![crate::dos::Change::Put(
        "inventory/meta/next".into(),
        "5".into(),
    )])
    .unwrap();
    assert!(!plan.source_unchanged(&db).unwrap());
    db.transact(vec![crate::dos::Change::Put(
        "inventory/meta/next".into(),
        "4".into(),
    )])
    .unwrap();
    assert_eq!(db.snapshot().unwrap(), plan.snapshot);
    assert!(!plan.source_unchanged(&db).unwrap());
    println!("D0S_LEGACY_MIGRATION_SOURCE_ABA_REJECTED");
    println!("D0S_LEGACY_MIGRATION_STAGED_REOPEN_EVIDENCE_PASS");
}

#[test]
fn legacy_migration_empty_and_full_quota_ring_wrap() {
    let schema = Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "quantity".into(),
                kind: Kind::Int,
                indexed: true,
            },
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: true,
            },
            Field {
                name: "active".into(),
                kind: Kind::Bool,
                indexed: true,
            },
        ],
    };
    let mut d = Data::new();
    d.insert("items/meta/schema".into(),r#"[{"name":"quantity","type":"int"},{"name":"name","type":"text"},{"name":"active","type":"bool"}]"#.into());
    let empty = parse_snapshot(d.clone(), "items", schema.clone()).unwrap();
    assert_eq!(empty.next, 1);
    assert!(empty.rows.is_empty());
    d.insert("items/meta/next".into(), "33".into());
    d.insert("items/meta/audit".into(), "64".into());
    for id in 1..=32 {
        d.insert(
            format!("items/record/{id}"),
            serde_json::json!({"revision":2,"values":[id,format!("item{id}"),true]}).to_string(),
        );
        d.insert(format!("items/audit/{id}"),serde_json::json!({"sequence":32+id,"action":"update","id":id,"revision":2,"actor":"owner","timestamp_unix":200+id}).to_string());
    }
    let plan = parse_snapshot(d.clone(), "items", schema.clone()).unwrap();
    assert_eq!(plan.rows.len(), 32);
    assert_eq!(plan.next, 33);
    let root =
        std::env::temp_dir().join(format!("un0-migrate-full-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    for dir in ["target", "evidence", "empty-target", "empty-evidence"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    let target = BTreeStore::open(&root.join("target"), [41; 16], &[42; 32]).unwrap();
    let evidence = BTreeStore::open(&root.join("evidence"), [51; 16], &[52; 32]).unwrap();
    let (p, e) = plan.stage(&target, &evidence).unwrap();
    plan.verify(&target, &p, &evidence, &e).unwrap();
    assert_eq!((Indexed { store: &target }).audit(&p).unwrap(), (32, 96));
    let target = BTreeStore::open(&root.join("empty-target"), [61; 16], &[62; 32]).unwrap();
    let evidence = BTreeStore::open(&root.join("empty-evidence"), [71; 16], &[72; 32]).unwrap();
    let (p, e) = empty.stage(&target, &evidence).unwrap();
    empty.verify(&target, &p, &evidence, &e).unwrap();
    d.insert(
        "items/record/33".into(),
        r#"{"revision":1,"values":[33,"extra",true]}"#.into(),
    );
    d.insert("items/meta/next".into(), "34".into());
    assert!(parse_snapshot(d, "items", schema).is_err());
    println!("D0S_LEGACY_MIGRATION_EMPTY_FULL_RING_BATCH_PASS");
}

#[test]
fn legacy_migration_adapter_uses_preserved_allocator_and_revisions() {
    let source = r#"table inventory = recordset("quantity:int") {
      route "/inventory"
      permit "read" "viewer"
      permit "write" "editor"
      permit "delete" "owner"
      on post { require field_quantity >= 0 "negative" }
    }"#;
    let adapter = Adapter::parse(source, &["quantity"]).unwrap();
    let schema = Schema {
        composite: vec![],
        fields: vec![Field {
            name: "quantity".into(),
            kind: Kind::Int,
            indexed: true,
        }],
    };
    let mut d = Data::new();
    d.insert(
        "inventory/meta/schema".into(),
        r#"[{"name":"quantity","type":"int"}]"#.into(),
    );
    d.insert("inventory/meta/next".into(), "8".into());
    d.insert(
        "inventory/record/2".into(),
        r#"{"revision":9,"values":[-5]}"#.into(),
    );
    let plan = parse_snapshot(d, "inventory", schema).unwrap();
    let root = std::env::temp_dir().join(format!(
        "un0-migrate-adapter-{:016x}",
        rand::random::<u64>()
    ));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    for dir in ["target", "evidence"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    let target = BTreeStore::open(&root.join("target"), [91; 16], &[92; 32]).unwrap();
    let evidence = BTreeStore::open(&root.join("evidence"), [93; 16], &[94; 32]).unwrap();
    assert!(plan.stage_bound(&target, &target, Some(&adapter)).is_err());
    let (p, e) = plan
        .stage_bound(&target, &evidence, Some(&adapter))
        .unwrap();
    plan.verify_bound(&target, &p, &evidence, &e, Some(&adapter))
        .unwrap();
    let t = Indexed { store: &target };
    use un0_core::Value;
    assert!(
        adapter
            .plan(
                &t,
                &p,
                "alice",
                "editor",
                Op::Update(2, 8, vec![Value::Int(5)])
            )
            .is_err()
    );
    let (_, changes) = adapter
        .plan(
            &t,
            &p,
            "alice",
            "editor",
            Op::Update(2, 9, vec![Value::Int(5)]),
        )
        .unwrap();
    let p2 = target.stage(&p, changes).unwrap();
    assert_eq!(t.row(&p2, &plan.schema, 2).unwrap().unwrap().revision, 10);
    let (id, changes) = adapter
        .plan(&t, &p2, "alice", "editor", Op::Create(vec![Value::Int(4)]))
        .unwrap();
    assert_eq!(id, 8);
    let p3 = target.stage(&p2, changes).unwrap();
    assert_eq!(adapter.migration_audit(&t, &p3, 9).unwrap(), (2, 2));
    assert!(
        plan.verify_bound(&target, &p3, &evidence, &e, Some(&adapter))
            .is_err()
    );
    let different = Adapter::parse(&format!("{source}\n# changed"), &["quantity"]).unwrap();
    assert!(
        plan.verify_bound(&target, &p, &evidence, &e, Some(&different))
            .is_err()
    );
    let projection=plan.reverse_row_projection(&target,&p3,&adapter).unwrap();
    assert_eq!(projection["inventory/meta/next"],"9");
    let r:LegacyRow=serde_json::from_str(&projection["inventory/record/2"]).unwrap();
    assert_eq!(r.revision,10);assert_eq!(r.values,vec![Scalar::Int(5)]);
    assert!(projection.contains_key("inventory/record/8"));
    assert!(!projection.keys().any(|k|k.contains("/audit/")||k.ends_with("/meta/audit")));
    let(_,changes)=adapter.plan(&t,&p3,"alice","owner",Op::Delete(2,10)).unwrap();
    let deleted=target.stage(&p3,changes).unwrap();
    let back=plan.reverse_row_projection(&target,&deleted,&adapter).unwrap();
    assert!(!back.contains_key("inventory/record/2"));
    assert!(back.contains_key("inventory/record/8"));
    assert_eq!(back["inventory/meta/next"],"9");
    let too_high=target.stage(&deleted,vec![adapter.migration_metadata("inventory",&plan.schema,4098).unwrap()]).unwrap();
    assert!(plan.reverse_row_projection(&target,&too_high,&adapter).is_err());
    let mut full=deleted.clone();
    for n in 0..32 {
        let(_,writes)=adapter.plan(&t,&full,"alice","editor",Op::Create(vec![Value::Int(n)])).unwrap();
        full=target.stage(&full,writes).unwrap();
    }
    assert_eq!(adapter.migration_audit(&t,&full,41).unwrap().0,33);
    assert!(plan.reverse_row_projection(&target,&full,&adapter).is_err());
    assert!(plan.reverse_row_projection(&target,&deleted,&different).is_err());
    assert_eq!(plan.reverse_row_projection(&target,&p,&adapter).unwrap()["inventory/meta/next"],"8");
    println!("D0S_LEGACY_REVERSE_ROW_PROJECTION_QUOTA_AND_DELETE_PASS");
    println!("D0S_LEGACY_MIGRATION_ADAPTER_NEXT_REVISION_PASS");
}

const MIGRATION_RECEIPT: &str = "migration/receipt/v1";
impl ImportPlan {
    fn receipt(
        &self,
        target: &BTreeStore,
        p: &Pin,
        evidence: &BTreeStore,
        e: &Pin,
    ) -> Result<String> {
        if self.source_head.is_none() {
            return Err("observed source identity required".into());
        }
        encode(&serde_json::json!({
            "format":"D0S_MIGRATION_RECEIPT_V1",
            "source_head":self.source_head,"source_witnessed":self.source_witnessed,
            "source_digest":self.digest,"namespace":self.namespace,"next":self.next,
            "target_store":hex::encode(target.objects.store),"target_generation":p.generation,"target_digest":p.digest,
            "evidence_store":hex::encode(evidence.objects.store),"evidence_generation":e.generation,"evidence_digest":e.digest
        }))
    }
    fn confirm_pair(
        &self,
        db: &Database,
        target: &BTreeStore,
        p: &Pin,
        evidence: &BTreeStore,
        e: &Pin,
        adapter: &Adapter,
        coordinator: &WitnessedPages<BTreeStore>,
    ) -> Result<String> {
        if target.objects.store == evidence.objects.store
            || coordinator.store.objects.store == target.objects.store
            || coordinator.store.objects.store == evidence.objects.store
        {
            return Err("distinct migration store identities required".into());
        }
        if !self.source_unchanged(db)? {
            return Err("migration source changed".into());
        }
        self.verify_bound(target, p, evidence, e, Some(adapter))?;
        self.receipt(target, p, evidence, e)
    }
    fn prepare_publication(
        &self,
        db: &Database,
        target: &BTreeStore,
        p: &Pin,
        evidence: &BTreeStore,
        e: &Pin,
        adapter: &Adapter,
        c: &WitnessedPages<BTreeStore>,
    ) -> Result<Head> {
        let receipt = self.confirm_pair(db, target, p, evidence, e, adapter, c)?;
        let before = c.current()?;
        if before.generation != 0 || c.store.verify_all(&before)? != 0 {
            return Err("migration coordinator is not empty".into());
        }
        c.prepare(
            &before,
            vec![Mutation::Put(MIGRATION_RECEIPT.into(), receipt)],
        )
    }
    // Recover candidate pins from the authenticated coordinator head, not an
    // unauthenticated local checkpoint or a newly generated replacement root.
    fn recover_pair(
        &self,
        c: &WitnessedPages<BTreeStore>,
        target: &BTreeStore,
        evidence: &BTreeStore,
    ) -> Result<(Pin, Pin)> {
        let head = c
            .witness
            .head()?
            .ok_or("migration coordinator not enrolled")?;
        let state = head
            .pending
            .as_ref()
            .map(|p| &p.after)
            .unwrap_or(&head.state);
        let cp = WitnessedPages::<BTreeStore>::pin(state)?;
        if cp.generation != 1 || c.store.verify_all(&cp)? != 1 {
            return Err("invalid migration coordinator root".into());
        }
        let raw = c
            .store
            .get(&cp, MIGRATION_RECEIPT)?
            .ok_or("missing migration receipt")?;
        let v: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| "invalid migration receipt")?;
        let read_pin = |name: &str| -> Result<Pin> {
            let generation = v
                .get(format!("{name}_generation"))
                .and_then(|v| v.as_u64())
                .ok_or("missing migration generation")?;
            let digest = v
                .get(format!("{name}_digest"))
                .and_then(|v| v.as_str())
                .filter(|s| valid_hash(s))
                .ok_or("invalid migration digest")?;
            Ok(Pin {
                generation,
                digest: digest.into(),
            })
        };
        let p = read_pin("target")?;
        let e = read_pin("evidence")?;
        if self.receipt(target, &p, evidence, &e)? != raw {
            return Err("migration recovery receipt mismatch".into());
        }
        Ok((p, e))
    }
    // Resume only the exact pair. Never blindly re-prepare a pending or committed receipt.
    // This attests a snapshot pair; it does not activate either store or fence legacy writers.
    fn resume_publication(
        &self,
        db: &Database,
        target: &BTreeStore,
        p: &Pin,
        evidence: &BTreeStore,
        e: &Pin,
        adapter: &Adapter,
        c: &WitnessedPages<BTreeStore>,
    ) -> Result<Pin> {
        let receipt = self.confirm_pair(db, target, p, evidence, e, adapter, c)?;
        let head = c
            .witness
            .head()?
            .ok_or("migration coordinator not enrolled")?;
        let published = if let Some(pending) = &head.pending {
            let before = WitnessedPages::<BTreeStore>::pin(&pending.before)?;
            let after = WitnessedPages::<BTreeStore>::pin(&pending.after)?;
            if before.generation != 0
                || after.generation != 1
                || c.store.verify_all(&before)? != 0
                || c.store.verify_all(&after)? != 1
                || c.store.get(&after, MIGRATION_RECEIPT)?.as_deref() != Some(receipt.as_str())
            {
                return Err("migration pending receipt mismatch".into());
            }
            // Fresh source check just before signed commit. No automatic cutover.
            if !self.source_unchanged(db)? {
                return Err("migration source changed".into());
            }
            c.resolve(&head, true)?
        } else {
            let p = WitnessedPages::<BTreeStore>::pin(&head.state)?;
            if p.generation != 1
                || c.store.verify_all(&p)? != 1
                || c.store.get(&p, MIGRATION_RECEIPT)?.as_deref() != Some(receipt.as_str())
            {
                return Err("migration committed receipt mismatch".into());
            }
            p
        };
        c.witness
            .verify(&WitnessedPages::<BTreeStore>::state(&published))?;
        if !self.source_unchanged(db)? {
            return Err("source changed after publication; no activation".into());
        }
        Ok(published)
    }
}
// One coordinator receipt attests the complete offline staged import set.
// This is not an activation or a source freeze.
const MIGRATION_SET_RECEIPT:&str="migration/set-receipt/v1";
struct SetMember<'a>{
    target:&'a BTreeStore,
    target_pin:&'a Pin,
    evidence:&'a BTreeStore,
    evidence_pin:&'a Pin,
    adapter:&'a Adapter,
}
fn confirm_import_set(plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,db:&Database,c:&WitnessedPages<BTreeStore>)->Result<String>{
    if plans.is_empty()||plans.len()>8||plans.keys().ne(members.keys()){
        return Err("complete migration table set required".into());
    }
    let first=plans.values().next().ok_or("empty migration set")?;
    // Validate the namespace set against the full captured source, not merely
    // against a caller-supplied subset of plans and members.
    let mut expected=BTreeSet::new();
    for key in first.snapshot.keys(){
        if key=="sys/native_witness_v1"{continue;}
        let (name,_)=key.split_once('/').ok_or("invalid source namespace")?;
        expected.insert(name);
    }
    if expected.into_iter().ne(plans.keys().map(String::as_str)){
        return Err("migration set omits a source namespace".into());
    }
    let mut stores=BTreeSet::from([c.store.objects.store]);
    let mut receipts=BTreeMap::new();
    for(name,plan) in plans{
        if plan.namespace!=*name||plan.source_head!=first.source_head||plan.source_witnessed!=first.source_witnessed||plan.digest!=first.digest{
            return Err("migration set source mismatch".into());
        }
        let m=&members[name];
        if !stores.insert(m.target.objects.store)||!stores.insert(m.evidence.objects.store){
            return Err("duplicate migration set store".into());
        }
        let raw=plan.confirm_pair(db,m.target,m.target_pin,m.evidence,m.evidence_pin,m.adapter,c)?;
        let receipt:serde_json::Value=serde_json::from_str(&raw).map_err(|_|"migration member receipt decode")?;
        receipts.insert(name.clone(),receipt);
    }
    if !first.source_unchanged(db)?{return Err("migration source changed".into());}
    encode(&serde_json::json!({"format":"D0S_MIGRATION_SET_V1","source_head":first.source_head,"source_digest":first.digest,"source_witnessed":first.source_witnessed,"tables":receipts}))
}
fn prepare_import_set(plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,db:&Database,c:&WitnessedPages<BTreeStore>)->Result<Head>{
    let receipt=confirm_import_set(plans,members,db,c)?;
    let before=c.current()?;
    if before.generation!=0||c.store.verify_all(&before)?!=0{return Err("migration set coordinator not empty".into());}
    c.prepare(&before,vec![Mutation::Put(MIGRATION_SET_RECEIPT.into(),receipt)])
}
// Recover the pins from the signed coordinator, without trusting an operator
// supplied candidate pin or creating replacement objects after interruption.
fn recover_import_set_pins(plans:&BTreeMap<String,ImportPlan>,c:&WitnessedPages<BTreeStore>)->Result<BTreeMap<String,(Pin,Pin)>>{
    let head=c.witness.head()?.ok_or("migration set coordinator not enrolled")?;
    let cp=WitnessedPages::<BTreeStore>::pin(head.pending.as_ref().map(|p|&p.after).unwrap_or(&head.state))?;
    if cp.generation!=1||c.store.verify_all(&cp)?!=1{return Err("invalid migration set coordinator root".into());}
    let raw=c.store.get(&cp,MIGRATION_SET_RECEIPT)?.ok_or("missing migration set receipt")?;
    let v:serde_json::Value=serde_json::from_str(&raw).map_err(|_|"migration set receipt decode")?;
    let tables=v.get("tables").and_then(|x|x.as_object()).ok_or("missing migration set tables")?;
    if v.get("format").and_then(|x|x.as_str())!=Some("D0S_MIGRATION_SET_V1")||plans.is_empty()||plans.len()>8||!plans.keys().eq(tables.keys()){
        return Err("migration set recovery membership mismatch".into());
    }
    let first=plans.values().next().ok_or("empty migration set")?;
    if v.get("source_head")!=Some(&serde_json::to_value(&first.source_head).map_err(|_|"migration source serialization")?)||v.get("source_digest").and_then(|x|x.as_str())!=Some(first.digest.as_str())||v.get("source_witnessed").and_then(|x|x.as_bool())!=Some(first.source_witnessed){
        return Err("migration set recovery source mismatch".into());
    }
    let mut pins=BTreeMap::new();
    for(name,table) in tables{
        let read=|prefix:&str|->Result<Pin>{
            let generation=table.get(format!("{prefix}_generation")).and_then(|x|x.as_u64()).filter(|n|*n>0).ok_or("invalid migration pin generation")?;
            let digest=table.get(format!("{prefix}_digest")).and_then(|x|x.as_str()).filter(|s|valid_hash(s)).ok_or("invalid migration pin digest")?;
            Ok(Pin{generation,digest:digest.into()})
        };
        pins.insert(name.clone(),(read("target")?,read("evidence")?));
    }
    Ok(pins)
}
fn resume_import_set(plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,db:&Database,c:&WitnessedPages<BTreeStore>)->Result<Pin>{
    let receipt=confirm_import_set(plans,members,db,c)?;
    let head=c.witness.head()?.ok_or("migration set coordinator not enrolled")?;
    let pin=|state:&crate::witness::State|WitnessedPages::<BTreeStore>::pin(state);
    let candidate=pin(head.pending.as_ref().map(|p|&p.after).unwrap_or(&head.state))?;
    if candidate.generation!=1||c.store.verify_all(&candidate)?!=1||c.store.get(&candidate,MIGRATION_SET_RECEIPT)?.as_deref()!=Some(receipt.as_str()){
        return Err("migration set receipt mismatch".into());
    }
    let published=if let Some(pending)=&head.pending{
        let before=pin(&pending.before)?;
        if before.generation!=0||c.store.verify_all(&before)?!=0{return Err("migration set predecessor mismatch".into());}
        c.resolve(&head,true)?
    }else{candidate};
    c.witness.verify(&WitnessedPages::<BTreeStore>::state(&published))?;
    if !plans.values().next().ok_or("empty migration set")?.source_unchanged(db)?{
        return Err("migration set source changed after commit; no activation".into());
    }
    Ok(published)
}
// Verify both signed authorities and exact imported table/evidence pairs
// before deriving the provenance for the offline reverse archive.
fn verified_reverse_archive_inputs(
    db:&Database,plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,
    import:&WitnessedPages<BTreeStore>,catalog:&WitnessedPages<BTreeStore>,
    anchor:&Pin,current:&Pin
)->Result<(Data,Data,String)>{
    let cp=import.current()?;
    let receipt=confirm_import_set(plans,members,db,import)?;
    if cp.generation!=1||import.store.verify_all(&cp)?!=1||import.store.get(&cp,MIGRATION_SET_RECEIPT)?.as_deref()!=Some(receipt.as_str()){
        return Err("reverse import receipt mismatch".into());
    }
    if import.store.objects.store==catalog.store.objects.store||members.values().any(|m|m.target.objects.store==catalog.store.objects.store||m.evidence.objects.store==catalog.store.objects.store){
        return Err("reverse catalog store collision".into());
    }
    let imported=members.iter().map(|(name,m)|(name.clone(),(m.target,m.adapter,m.target_pin.clone()))).collect();
    let(pins,deltas)=super::page_tenant_tx::reverse_catalog_inputs(catalog,&imported,anchor,current)?;
    let mut rows=Data::new();
    let mut history=Data::new();
    for(name,plan) in plans{
        let m=&members[name];
        let projected=plan.reverse_row_projection(m.target,&pins[name],m.adapter)?;
        let(legacy,archive)=plan.reverse_audit_projection(projected,&deltas)?;
        for(k,v) in legacy{if rows.insert(k,v).is_some(){return Err("reverse duplicate row key".into());}}
        for(k,v) in archive{if history.insert(k,v).is_some(){return Err("reverse duplicate history key".into());}}
    }
    if import.current()?!=cp||catalog.current()?!=*current||!plans.values().next().ok_or("empty migration set")?.source_unchanged(db)?{
        return Err("reverse projection source changed".into());
    }
    let provenance=hash(encode(&serde_json::json!({"format":"D0S_REVERSE_PROVENANCE_V1","import_store":hex::encode(import.store.objects.store),"import_head":WitnessedPages::<BTreeStore>::state(&cp),"import_receipt_sha256":hash(receipt.as_bytes()),"catalog_store":hex::encode(catalog.store.objects.store),"catalog_anchor":WitnessedPages::<BTreeStore>::state(anchor),"catalog_head":WitnessedPages::<BTreeStore>::state(current),"legacy_sha256":hash(encode(&rows)?.as_bytes()),"history_sha256":hash(encode(&history)?.as_bytes())}))?.as_bytes());
    Ok((rows,history,provenance))
}
// Materialize a separately encrypted offline candidate, never the old DB or
// serving directory. Require the signed archive to be committed already.
fn reverse_legacy_candidate(
    out:&Path,key:&[u8;32],db:&Database,plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,
    import:&WitnessedPages<BTreeStore>,catalog:&WitnessedPages<BTreeStore>,anchor:&Pin,current:&Pin,
    archive:&BTreeStore,archive_authority:&WitnessedPages<BTreeStore>
)->Result<()>{
    let (rows,history,proof)=verified_reverse_archive_inputs(db,plans,members,import,catalog,anchor,current)?;
    let sealed=archive_authority.current()?;
    verify_reverse_archive_committed(archive_authority,archive,&history,&proof)?;
    if archive_authority.current()?!=sealed{return Err("reverse archive changed".into());}
    // The new directory is only a candidate and has no runtime configuration.
    let stage=crate::instance_backup::stage(out)?;
    let path=stage.join("candidate.d0s");
    Database::init(&path,key)?;
    let candidate=Database::from_secret(path.clone(),key)?;
    if candidate.migration_snapshot()?.2{return Err("offline candidate must use separate unenrolled location".into());}
    let mut changes=Vec::new();
    for(k,v) in &rows{
        changes.push(crate::dos::Change::Put(k.clone(),v.clone()));
        if changes.len()==64{candidate.transact(std::mem::take(&mut changes))?;}
    }
    if !changes.is_empty(){candidate.transact(changes)?;}
    drop(candidate);
    let reopened=Database::from_secret(path,key)?;
    if reopened.snapshot()?!=rows{return Err("reverse candidate readback mismatch".into());}
    drop(reopened);
    // Recheck all verified inputs before exposing the offline candidate.
    let (again,retained,again_proof)=verified_reverse_archive_inputs(db,plans,members,import,catalog,anchor,current)?;
    if again!=rows||retained!=history||again_proof!=proof||archive_authority.current()?!=sealed{
        return Err("reverse candidate inputs changed".into());
    }
    verify_reverse_archive_committed(archive_authority,archive,&retained,&again_proof)?;
    crate::instance_backup::sync_dir(&stage)?;
    crate::instance_backup::publish(&stage,out)
}
// Read-only readiness check. The candidate must already be enrolled under
// a dedicated native Witness binding; this does not authorize serving it.
fn verify_protected_reverse_candidate(
    candidate:&Database,db:&Database,plans:&BTreeMap<String,ImportPlan>,members:&BTreeMap<String,SetMember<'_>>,
    import:&WitnessedPages<BTreeStore>,catalog:&WitnessedPages<BTreeStore>,anchor:&Pin,current:&Pin,
    archive:&BTreeStore,archive_authority:&WitnessedPages<BTreeStore>
)->Result<crate::witness::State>{
    let(rows,history,proof)=verified_reverse_archive_inputs(db,plans,members,import,catalog,anchor,current)?;
    let sealed=archive_authority.current()?;
    verify_reverse_archive_committed(archive_authority,archive,&history,&proof)?;
    let(mut actual,head,witnessed)=candidate.migration_snapshot()?;
    if !witnessed{return Err("protected reverse candidate required".into());}
    let stream=actual.remove("sys/native_witness_v1").ok_or("reverse native enrollment missing")?;
    if [import.witness.stream(),catalog.witness.stream(),archive_authority.witness.stream()].contains(&stream.as_str()){
        return Err("reverse native stream collision".into());
    }
    if db.migration_snapshot()?.0.get("sys/native_witness_v1")==Some(&stream){
        return Err("reverse candidate must not reuse original stream".into());
    }
    if actual!=rows{return Err("reverse protected candidate contents mismatch".into());}
    if archive_authority.current()?!=sealed||catalog.current()?!=*current||!plans.values().next().ok_or("empty migration set")?.source_unchanged(db)?||candidate.migration_snapshot()?.1!=head{
        return Err("reverse protected candidate inputs changed".into());
    }
    Ok(head)
}
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) fn signed_import_set_probe(root:&Path,binding:Binding,catalog_binding:Binding,archive_binding:Binding,reverse_binding:Binding)->Result<()>{
    let path=root.join("legacy.d0s");
    Database::init(&path,&[47;32])?;
    let db=Database::from_secret(path.clone(),&[47;32])?;
    let source=r#"
table inventory = recordset("quantity:int") {
 page "Inventory"
 route "/inventory"
 permit "read" "viewer"
 permit "write" "editor"
 permit "delete" "owner"
}
table orders = recordset("quantity:int") {
 page "Orders"
 route "/orders"
 permit "read" "viewer"
 permit "write" "editor"
 permit "delete" "owner"
}
"#;
    let i=Adapter::parse_selected(source,&["quantity"],Some("inventory"))?;
    let o=Adapter::parse_selected(source,&["quantity"],Some("orders"))?;
    let schemas=BTreeMap::from([("inventory".into(),i.evolution_schema()),("orders".into(),o.evolution_schema())]);
    let mut writes=vec![];
    for(name,id,next) in [("inventory",2u64,8u64),("orders",5,11)]{
        let mut put=|suffix:&str,value:String|writes.push(crate::dos::Change::Put(format!("{name}/{suffix}"),value));
        put("meta/schema",r#"[{"name":"quantity","type":"int"}]"#.into());
        put("meta/next",next.to_string());
        put("meta/audit","1".into());
        put(&format!("record/{id}"),serde_json::json!({"revision":1,"values":[id as i64]}).to_string());
        put("audit/1",serde_json::json!({"sequence":1,"action":"create","id":id,"revision":1,"actor":"fixture","timestamp_unix":101}).to_string());
    }
    db.transact(writes)?;
    let mut plans=ImportPlan::from_db_set(&db,&schemas)?;
    let original=fs::read(&path).map_err(|e|e.to_string())?;
    for dir in ["it","ie","ot","oe","coordinator"]{fs::create_dir(root.join(dir)).map_err(|e|e.to_string())?;}
    let it=BTreeStore::open(&root.join("it"),[81;16],&[82;32])?;
    let ie=BTreeStore::open(&root.join("ie"),[83;16],&[84;32])?;
    let ot=BTreeStore::open(&root.join("ot"),[85;16],&[86;32])?;
    let oe=BTreeStore::open(&root.join("oe"),[87;16],&[88;32])?;
    let (ip,iep)=plans["inventory"].stage_bound(&it,&ie,Some(&i))?;
    let (op,oep)=plans["orders"].stage_bound(&ot,&oe,Some(&o))?;
    let mut members=BTreeMap::from([
        ("inventory".into(),SetMember{target:&it,target_pin:&ip,evidence:&ie,evidence_pin:&iep,adapter:&i}),
        ("orders".into(),SetMember{target:&ot,target_pin:&op,evidence:&oe,evidence_pin:&oep,adapter:&o}),
    ]);
    let open=||WitnessedPages::open(BTreeStore::open(&root.join("coordinator"),[188;16],&[89;32])?,binding.clone());
    let c=open()?;
    let genesis=c.enroll()?;
    let removed=members.remove("orders").unwrap();
    let omitted=plans.remove("orders").unwrap();
    assert!(prepare_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(c.current()?,genesis);
    plans.insert("orders".into(),omitted);
    assert!(prepare_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(c.current()?,genesis);
    members.insert("orders".into(),removed);
    let pending=prepare_import_set(&plans,&members,&db,&c)?;
    assert!(c.current().is_err());
    drop(c);
    let c=open()?;
    let removed=members.remove("orders").unwrap();
    assert!(resume_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(c.witness.head()?.as_ref(),Some(&pending));
    members.insert("orders".into(),removed);
    let removed=members.remove("orders").unwrap();
    members.insert("orders".into(),SetMember{target:&it,target_pin:&ip,evidence:&oe,evidence_pin:&oep,adapter:&o});
    assert!(resume_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(c.witness.head()?.as_ref(),Some(&pending));
    members.insert("orders".into(),removed);
    let pins=recover_import_set_pins(&plans,&c)?;
    assert_eq!(pins["inventory"],(ip.clone(),iep.clone()));
    assert_eq!(pins["orders"],(op.clone(),oep.clone()));
    // Simulate missing persisted evidence in a disposable fixture, then
    // restore the same encrypted object. Never re-stage a replacement root.
    let object=root.join("oe").join(&oep.digest);
    let held=root.join("held-evidence-object");
    fs::rename(&object,&held).map_err(|e|e.to_string())?;
    let failed=resume_import_set(&plans,&members,&db,&c);
    fs::rename(&held,&object).map_err(|e|e.to_string())?;
    assert!(failed.is_err());
    assert_eq!(c.witness.head()?.as_ref(),Some(&pending));
    // Reconstruct the exact member set from the signed pins after restart.
    let recovered=BTreeMap::from([
        ("inventory".into(),SetMember{target:&it,target_pin:&pins["inventory"].0,evidence:&ie,evidence_pin:&pins["inventory"].1,adapter:&i}),
        ("orders".into(),SetMember{target:&ot,target_pin:&pins["orders"].0,evidence:&oe,evidence_pin:&pins["orders"].1,adapter:&o}),
    ]);
    let published=resume_import_set(&plans,&recovered,&db,&c)?;
    assert_eq!(recover_import_set_pins(&plans,&c)?,pins);
    println!("D0S_IMPORT_SET_SIGNED_PIN_RECOVERY_MISSING_EVIDENCE_PASS");
    assert_eq!(published.generation,1);
    assert_eq!(resume_import_set(&plans,&members,&db,&c)?,published);
    assert!(prepare_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(fs::read(&path).map_err(|e|e.to_string())?,original);
    for dir in ["live-catalog","reverse-history","reverse-coordinator"]{fs::create_dir(root.join(dir)).map_err(|e|e.to_string())?;}
    let catalog=WitnessedPages::open(BTreeStore::open(&root.join("live-catalog"),[186;16],&[90;32])?,catalog_binding)?;
    let imported=BTreeMap::from([("inventory".into(),(&it,&i,ip.clone())),("orders".into(),(&ot,&o,op.clone()))]);
    let(anchor,live)=super::page_tenant_tx::fixture_import_catalog(&catalog,&imported)?;
    let(rows,history,provenance)=verified_reverse_archive_inputs(&db,&plans,&members,&c,&catalog,&anchor,&live)?;
    assert_eq!(history.len(),5);
    assert_eq!(rows["inventory/meta/audit"],"2");
    assert_eq!(rows["orders/meta/audit"],"3");
    assert_eq!(rows["orders/meta/next"],"12");
    assert!(!rows.contains_key("orders/record/5"));
    assert!(rows.contains_key("orders/record/11"));
    let updated:LegacyRow=serde_json::from_str(&rows["inventory/record/2"]).map_err(|_|"reverse fixture row")?;
    assert_eq!((updated.revision,updated.values),(2,vec![Scalar::Int(17)]));
    assert!(verified_reverse_archive_inputs(&db,&plans,&members,&c,&catalog,&anchor,&anchor).is_err());
    let archive=BTreeStore::open(&root.join("reverse-history"),[92;16],&[93;32])?;
    let ac=WitnessedPages::open(BTreeStore::open(&root.join("reverse-coordinator"),[187;16],&[94;32])?,archive_binding)?;
    ac.enroll()?;
    let ap=stage_reverse_archive(&archive,&history)?;
    let pending_archive=prepare_reverse_archive(&ac,&archive,&ap,&history,&provenance)?;
    let forbidden_output=root.join("pending-archive-must-not-publish");
    assert!(verify_reverse_archive_committed(&ac,&archive,&history,&provenance).is_err());
    assert!(reverse_legacy_candidate(&forbidden_output,&[95;32],&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac).is_err());
    assert!(!forbidden_output.exists());
    assert_eq!(ac.witness.head()?.as_ref(),Some(&pending_archive));
    let(_,again,proof)=verified_reverse_archive_inputs(&db,&plans,&members,&c,&catalog,&anchor,&live)?;
    assert_eq!(proof,provenance);
    assert_eq!(resume_reverse_archive(&ac,&archive,&again,&proof)?,ap);
    let archive_head=ac.witness.head()?;
    assert_eq!(verify_reverse_archive_committed(&ac,&archive,&history,&provenance)?,ap);
    assert!(verify_reverse_archive_committed(&ac,&archive,&history,&"b".repeat(64)).is_err());
    assert_eq!(ac.witness.head()?,archive_head);
    println!("D0S_REVERSE_ARCHIVE_READ_ONLY_PENDING_REFUSAL_PASS");
    let out=root.join("offline-reverse-candidate");
    let key=[95;32];
    reverse_legacy_candidate(&out,&key,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac)?;
    let output=out.join("candidate.d0s");
    let candidate=Database::from_secret(output.clone(),&key)?;
    assert_eq!(candidate.snapshot()?,rows);
    let restored=ImportPlan::from_db_set(&candidate,&schemas)?;
    assert_eq!(restored["inventory"].rows[0].revision,2);
    assert_eq!(restored["orders"].rows[0].id,11);
    assert_eq!(restored["orders"].next,12);
    assert_eq!(restored["orders"].snapshot["orders/meta/audit"],"3");
    drop(candidate);
    let before=fs::read(&output).map_err(|e|e.to_string())?;
    assert!(reverse_legacy_candidate(&out,&key,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac).is_err());
    assert_eq!(fs::read(&output).map_err(|e|e.to_string())?,before);
    assert_eq!(fs::read(&path).map_err(|e|e.to_string())?,original);
    assert!(Database::from_secret(output,&[96;32])?.snapshot().is_err());
    println!("D0S_REVERSE_LEGACY_OFFLINE_CANDIDATE_REOPEN_NO_OVERWRITE_PASS");
    let output=out.join("candidate.d0s");
    let plain=Database::from_secret(output.clone(),&key)?;
    assert!(verify_protected_reverse_candidate(&plain,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac).is_err());
    drop(plain);
    let protected=Database::fixture_with_witness(output.clone(),&key,reverse_binding.clone())?;
    protected.enroll_witness()?;
    let protected_head=verify_protected_reverse_candidate(&protected,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac)?;
    let mut expected_rows=rows.clone();
    expected_rows.insert("sys/native_witness_v1".into(),reverse_binding.stream.clone());
    assert_eq!(protected.snapshot()?,expected_rows);
    drop(protected);
    assert!(Database::from_secret(output.clone(),&key)?.snapshot().is_err());
    let protected=Database::fixture_with_witness(output,&key,reverse_binding)?;
    assert_eq!(verify_protected_reverse_candidate(&protected,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac)?,protected_head);
    // A legitimate subsequent write changes the protected head; the original
    // reverse projection cannot authorize that now-different candidate.
    protected.transact(vec![crate::dos::Change::Put("inventory/record/2".into(),r#"{"revision":3,"values":[18]}"#.into())])?;
    assert!(verify_protected_reverse_candidate(&protected,&db,&plans,&members,&c,&catalog,&anchor,&live,&archive,&ac).is_err());
    assert_eq!(fs::read(&path).map_err(|e|e.to_string())?,original);
    println!("D0S_REVERSE_NATIVE_WITNESS_READINESS_REOPEN_AND_DIVERGENCE_PASS");

    println!("D0S_REVERSE_ARCHIVE_VERIFIED_IMPORT_AND_CATALOG_PROVENANCE_PASS");
    // An attestation of a snapshot is not permission to activate after source changes.
    db.transact(vec![crate::dos::Change::Put("orders/record/5".into(),r#"{"revision":2,"values":[9]}"#.into())])?;
    assert!(resume_import_set(&plans,&members,&db,&c).is_err());
    assert_eq!(c.current()?,published);
    println!("D0S_SIGNED_IMPORT_SET_COMPLETE_ATOMIC_RESUME_AND_SOURCE_CHANGE_PASS");
    Ok(())
}
// Offline retained-history archive. Its receipt binds exact projected bytes
// and caller-supplied provenance; it does not establish live cutover authority.
const REVERSE_ARCHIVE_RECEIPT:&str="migration/reverse-archive/v1";
fn reverse_archive_receipt(archive:&BTreeStore,p:&Pin,history:&Data,provenance:&str)->Result<String>{
    if !valid_hash(provenance)||history.is_empty()||history.len()>100_032{
        return Err("reverse archive provenance or count".into());
    }
    if archive.verify_all(p)?!=history.len(){return Err("reverse archive count mismatch".into());}
    for(k,v) in history{
        if archive.get(p,k)?.as_ref()!=Some(v){return Err("reverse archive contents mismatch".into());}
    }
    encode(&serde_json::json!({"format":"D0S_REVERSE_ARCHIVE_V1","store":hex::encode(archive.objects.store),"generation":p.generation,"digest":p.digest,"history_sha256":hash(encode(history)?.as_bytes()),"count":history.len(),"provenance_sha256":provenance}))
}
fn stage_reverse_archive(archive:&BTreeStore,history:&Data)->Result<Pin>{
    if history.is_empty()||history.len()>100_032{return Err("reverse archive count quota".into());}
    let mut p=archive.genesis()?;
    let mut writes=Vec::new();
    let mut bytes=0usize;
    for(k,v) in history{
        bytes=bytes.checked_add(k.len()+v.len()+128).ok_or("reverse archive memory overflow")?;
        if bytes>32*1024*1024{return Err("reverse archive memory quota".into());}
        writes.push(Mutation::Put(k.clone(),v.clone()));
        if writes.len()==64{p=archive.stage(&p,std::mem::take(&mut writes))?;}
    }
    if !writes.is_empty(){p=archive.stage(&p,writes)?;}
    Ok(p)
}
fn prepare_reverse_archive(c:&WitnessedPages<BTreeStore>,archive:&BTreeStore,p:&Pin,history:&Data,provenance:&str)->Result<Head>{
    if c.store.objects.store==archive.objects.store{return Err("reverse archive store collision".into());}
    let receipt=reverse_archive_receipt(archive,p,history,provenance)?;
    let before=c.current()?;
    if before.generation!=0||c.store.verify_all(&before)?!=0{return Err("reverse archive coordinator not empty".into());}
    c.prepare(&before,vec![Mutation::Put(REVERSE_ARCHIVE_RECEIPT.into(),receipt)])
}
// Read-only consumers must not resolve a prepared archive. Keep verification
// separate from the explicit operator resume path.
fn verify_reverse_archive_committed(c:&WitnessedPages<BTreeStore>,archive:&BTreeStore,history:&Data,provenance:&str)->Result<Pin>{
    if c.store.objects.store==archive.objects.store{return Err("reverse archive store collision".into());}
    let cp=c.current()?;
    let p=verify_reverse_archive_at(c,archive,&cp,history,provenance)?;
    if c.current()?!=cp{return Err("reverse archive changed during verification".into());}
    Ok(p)
}
fn verify_reverse_archive_at(c:&WitnessedPages<BTreeStore>,archive:&BTreeStore,cp:&Pin,history:&Data,provenance:&str)->Result<Pin>{
    if cp.generation!=1||c.store.verify_all(cp)?!=1{return Err("reverse archive receipt root".into());}
    let raw=c.store.get(cp,REVERSE_ARCHIVE_RECEIPT)?.ok_or("reverse archive receipt absent")?;
    let v:serde_json::Value=serde_json::from_str(&raw).map_err(|_|"reverse archive receipt decode")?;
    let p=Pin{generation:v.get("generation").and_then(|v|v.as_u64()).ok_or("reverse archive generation")?,digest:v.get("digest").and_then(|v|v.as_str()).filter(|s|valid_hash(s)).ok_or("reverse archive digest")?.into()};
    if raw!=reverse_archive_receipt(archive,&p,history,provenance)?{return Err("reverse archive receipt mismatch".into());}
    Ok(p)
}
fn resume_reverse_archive(c:&WitnessedPages<BTreeStore>,archive:&BTreeStore,history:&Data,provenance:&str)->Result<Pin>{
    if c.store.objects.store==archive.objects.store{return Err("reverse archive store collision".into());}
    let h=c.witness.head()?.ok_or("reverse archive coordinator not enrolled")?;
    let cp=WitnessedPages::<BTreeStore>::pin(h.pending.as_ref().map(|p|&p.after).unwrap_or(&h.state))?;
    let p=verify_reverse_archive_at(c,archive,&cp,history,provenance)?;
    let done=if let Some(pending)=&h.pending{
        let before=WitnessedPages::<BTreeStore>::pin(&pending.before)?;
        if before.generation!=0||c.store.verify_all(&before)?!=0{return Err("reverse archive predecessor".into());}
        c.resolve(&h,true)?
    }else{cp};
    c.witness.verify(&WitnessedPages::<BTreeStore>::state(&done))?;
    Ok(p)
}
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) fn reverse_archive_probe(root:&Path,binding:Binding)->Result<()>{
    let mut history=Data::new();
    for n in 1..=70u64{
        history.insert(format!("inventory/history/{n:016x}"),encode(&serde_json::json!({"sequence":n,"action":"update","id":1,"revision":n,"actor":"fixture","timestamp_unix":100+n}))?);
    }
    let provenance=hash(b"isolated provenance fixture, not live source");
    for dir in ["archive","coordinator"]{fs::create_dir(root.join(dir)).map_err(|e|e.to_string())?;}
    let open_archive=||BTreeStore::open(&root.join("archive"),[81;16],&[82;32]);
    let open=||WitnessedPages::open(BTreeStore::open(&root.join("coordinator"),[188;16],&[89;32])?,binding.clone());
    let a=open_archive()?;
    let c=open()?;
    c.enroll()?;
    let p=stage_reverse_archive(&a,&history)?;
    let h=prepare_reverse_archive(&c,&a,&p,&history,&provenance)?;
    drop(c);drop(a);
    let c=open()?;let a=open_archive()?;
    assert!(resume_reverse_archive(&c,&a,&history,&"b".repeat(64)).is_err());
    let mut altered=history.clone();
    altered.pop_first();
    assert!(resume_reverse_archive(&c,&a,&altered,&provenance).is_err());
    let path=root.join("archive").join(&p.digest);
    let held=root.join("held-archive-manifest");
    fs::rename(&path,&held).map_err(|e|e.to_string())?;
    let rejected=resume_reverse_archive(&c,&a,&history,&provenance);
    fs::rename(&held,&path).map_err(|e|e.to_string())?;
    assert!(rejected.is_err());
    assert_eq!(c.witness.head()?.as_ref(),Some(&h));
    assert_eq!(resume_reverse_archive(&c,&a,&history,&provenance)?,p);
    assert_eq!(resume_reverse_archive(&c,&a,&history,&provenance)?,p);
    assert_eq!(a.verify_all(&p)?,70);
    println!("D0S_REVERSE_ARCHIVE_SIGNED_RESTART_MISSING_OBJECT_AND_EXACT_RESUME_PASS");
    Ok(())
}
#[cfg(test)]
pub(crate) fn witness_migration_probe(
    root: &Path,
    id: [u8; 16],
    binding: Binding,
    history_source_binding: Binding,
    history_cutover_binding: Binding,
) -> Result<()> {
    let source = r#"table inventory = recordset("quantity:int") {
      route "/inventory"
      permit "read" "viewer"
      permit "write" "editor"
      permit "delete" "owner"
      on post { require field_quantity >= 0 "negative" }
    }"#;
    let adapter = Adapter::parse(source, &["quantity"])?;
    let schema = Schema {
        composite: vec![],
        fields: vec![Field {
            name: "quantity".into(),
            kind: Kind::Int,
            indexed: true,
        }],
    };
    let path = root.join("legacy.d0s");
    Database::init(&path, &[12; 32])?;
    let db = Database::from_secret(path, &[12; 32])?;
    db.transact(vec![
        crate::dos::Change::Put(
            "inventory/meta/schema".into(),
            r#"[{"name":"quantity","type":"int"}]"#.into(),
        ),
        crate::dos::Change::Put("inventory/meta/next".into(), "8".into()),
        crate::dos::Change::Put(
            "inventory/record/2".into(),
            r#"{"revision":9,"values":[-5]}"#.into(),
        ),
    ])?;

    // Use retained real-format audit entries in the synthetic legacy fixture.
    let mut history_changes = vec![crate::dos::Change::Put(
        "inventory/meta/audit".into(),
        "9".into(),
    )];
    for seq in 1..=9u64 {
        let action = if seq == 1 { "create" } else { "update" };
        history_changes.push(crate::dos::Change::Put(format!("inventory/audit/{seq}"),serde_json::json!({"sequence":seq,"action":action,"id":2,"revision":seq,"actor":"fixture","timestamp_unix":100+seq}).to_string()));
    }
    db.transact(history_changes)?;
    let plan = ImportPlan::from_db(&db, "inventory", schema)?;
    for dir in ["target", "evidence", "coordinator"] {
        fs::create_dir(root.join(dir)).map_err(|_| "migration fixture directory")?;
    }
    let target = BTreeStore::open(&root.join("target"), [75; 16], &[76; 32])?;
    let evidence = BTreeStore::open(&root.join("evidence"), [77; 16], &[78; 32])?;
    let (p, e) = plan.stage_bound(&target, &evidence, Some(&adapter))?;
    let open = || {
        WitnessedPages::open(
            BTreeStore::open(&root.join("coordinator"), id, &[79; 32])?,
            binding.clone(),
        )
    };
    let c = open()?;
    c.enroll()?;
    let pending = plan.prepare_publication(&db, &target, &p, &evidence, &e, &adapter, &c)?;
    assert!(c.current().is_err());
    assert!(
        plan.prepare_publication(&db, &target, &p, &evidence, &e, &adapter, &c)
            .is_err()
    );
    // Simulate restart of all stores and reconstruct pins/plan from the signed
    // pending receipt and the freshly verified source (no saved in-memory pins).
    drop(c);
    drop(target);
    drop(evidence);
    let schema = plan.schema.clone();
    drop(plan);
    let plan = ImportPlan::from_db(&db, "inventory", schema)?;
    let c = open()?;
    let target = BTreeStore::open(&root.join("target"), [75; 16], &[76; 32])?;
    let evidence = BTreeStore::open(&root.join("evidence"), [77; 16], &[78; 32])?;
    let (p, e) = plan.recover_pair(&c, &target, &evidence)?;
    let file = evidence.objects.object(&e.digest)?;
    let bytes = fs::read(&file).map_err(|_| "evidence fixture read")?;
    fs::remove_file(&file).map_err(|_| "evidence fixture remove")?;
    assert!(
        plan.resume_publication(&db, &target, &p, &evidence, &e, &adapter, &c)
            .is_err()
    );
    assert_eq!(c.witness.head()?.as_ref(), Some(&pending));
    fs::write(&file, bytes).map_err(|_| "evidence fixture restore")?;
    let published = plan.resume_publication(&db, &target, &p, &evidence, &e, &adapter, &c)?;
    assert_eq!(published.generation, 1);
    drop(c);
    let c = open()?;
    assert_eq!(
        plan.resume_publication(&db, &target, &p, &evidence, &e, &adapter, &c)?,
        published
    );
    assert!(
        plan.resume_publication(&db, &target, &e, &evidence, &e, &adapter, &c)
            .is_err()
    );
    db.transact(vec![crate::dos::Change::Put(
        "inventory/meta/next".into(),
        "9".into(),
    )])?;
    assert!(
        plan.resume_publication(&db, &target, &p, &evidence, &e, &adapter, &c)
            .is_err()
    );
    assert_eq!(c.current()?, published);

    // Publish the exact staged import ancestors in this disposable signed fixture.
    let signed_source = WitnessedPages::open(
        BTreeStore::open(&root.join("target"), [75; 16], &[76; 32])?,
        history_source_binding,
    )?;
    let genesis = signed_source.enroll()?;
    let mut chain = vec![p.clone()];
    let mut at = p.clone();
    while at.generation > 0 {
        at = Pin {
            generation: at.generation - 1,
            digest: signed_source
                .store
                .previous(&at)?
                .ok_or("history fixture ancestor")?,
        };
        chain.push(at.clone());
    }
    assert_eq!(at, genesis);
    chain.reverse();
    for pair in chain.windows(2) {
        let pending = signed_source.witness.prepare(
            WitnessedPages::<BTreeStore>::state(&pair[0]),
            WitnessedPages::<BTreeStore>::state(&pair[1]),
        )?;
        assert_eq!(signed_source.resolve(&pending, true)?, pair[1]);
    }
    let (_, changes) = adapter.plan(
        &Indexed {
            store: &signed_source.store,
        },
        &p,
        "fixture",
        "editor",
        Op::Update(2, 9, vec![un0_core::Value::Int(6)]),
    )?;
    let current = signed_source.transact(&p, changes)?;
    let history = verified_history(&signed_source.store, &current, &adapter, &evidence, &c)?;
    assert_eq!(history.events.len(), 9);
    assert_eq!(history.events[0].0, 1);
    assert_eq!(history.events[8].0, 9);
    assert!(history.bind(&signed_source.store, &p).is_err());
    let file = evidence.objects.object(&e.digest)?;
    let bytes = fs::read(&file).map_err(|_| "history evidence read")?;
    fs::remove_file(&file).map_err(|_| "history evidence remove")?;
    assert!(verified_history(&signed_source.store, &current, &adapter, &evidence, &c).is_err());
    fs::write(&file, bytes).map_err(|_| "history evidence restore")?;
    super::page_schema_evolution::history_cutover_probe(
        root,
        &signed_source,
        &adapter,
        source,
        &history,
        history_cutover_binding,
    )?;
    println!("D0S_LEGACY_HISTORY_RECONSTRUCTED_FROM_SIGNED_EVIDENCE_PASS");
    println!("D0S_MIGRATION_SIGNED_PAIR_PENDING_RESUME_IDEMPOTENT_PASS");
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryLink {
    source_store: String,
    source_head: crate::witness::State,
    import_head: crate::witness::State,
    coordinator_store: String,
    coordinator_head: crate::witness::State,
    evidence_store: String,
    evidence_head: crate::witness::State,
    receipt_sha256: String,
    audit_sha256: String,
    retained_first: Option<u64>,
    retained_last: Option<u64>,
    retained_count: usize,
    legacy_witnessed: bool,
}
pub(super) struct VerifiedHistory {
    link: HistoryLink,
    events: Vec<(u64, String)>,
}
impl VerifiedHistory {
    pub(super) fn bind(&self, source: &BTreeStore, p: &Pin) -> Result<HistoryLink> {
        if self.link.source_store != hex::encode(source.objects.store)
            || self.link.source_head != WitnessedPages::<BTreeStore>::state(p)
        {
            return Err("legacy history source binding mismatch".into());
        }
        Ok(self.link.clone())
    }
}
// Reconstruct preserved history from the authenticated receipt and evidence,
// without access to the original mutable legacy DB.
pub(super) fn verified_history(
    source: &BTreeStore,
    current: &Pin,
    adapter: &Adapter,
    evidence: &BTreeStore,
    c: &WitnessedPages<BTreeStore>,
) -> Result<VerifiedHistory> {
    if source.objects.store == evidence.objects.store
        || source.objects.store == c.store.objects.store
        || evidence.objects.store == c.store.objects.store
    {
        return Err("history store collision".into());
    }
    let cp = c.current()?;
    if cp.generation != 1 || c.store.verify_all(&cp)? != 1 {
        return Err("history receipt root".into());
    }
    let raw = c
        .store
        .get(&cp, MIGRATION_RECEIPT)?
        .ok_or("history receipt missing")?;
    let v: serde_json::Value = serde_json::from_str(&raw).map_err(|_| "history receipt decode")?;
    let read_pin = |name: &str| -> Result<Pin> {
        let generation = v
            .get(format!("{name}_generation"))
            .and_then(|x| x.as_u64())
            .ok_or("history generation")?;
        let digest = v
            .get(format!("{name}_digest"))
            .and_then(|x| x.as_str())
            .filter(|x| valid_hash(x))
            .ok_or("history digest")?;
        Ok(Pin {
            generation,
            digest: digest.into(),
        })
    };
    let p = read_pin("target")?;
    let e = read_pin("evidence")?;
    source.verify_all(current)?;
    // Only an exact ancestor in this store may supply historical evidence.
    if current.generation < p.generation || current.generation - p.generation > 4096 {
        return Err("history ancestry quota".into());
    }
    let mut at = current.clone();
    while at.generation > p.generation {
        let previous = source.previous(&at)?.ok_or("history ancestor missing")?;
        at = Pin {
            generation: at.generation - 1,
            digest: previous,
        };
    }
    if at != p {
        return Err("history import not ancestor".into());
    }
    let mut snapshot = Data::new();
    evidence.verify_all(&e)?;
    evidence.scan_each(&e, |k, v| {
        if let Some(key) = k.strip_prefix("source/") {
            if snapshot.len() >= 100 || snapshot.insert(key.into(), v.into()).is_some() {
                return Err("history snapshot quota".into());
            }
        } else if k != "migration/v1" {
            return Err("history evidence key".into());
        }
        Ok(())
    })?;
    let ns = v
        .get("namespace")
        .and_then(|x| x.as_str())
        .ok_or("history namespace")?;
    let mut plan = parse_snapshot(snapshot, ns, adapter.evolution_schema())?;
    plan.source_head = Some(
        serde_json::from_value(v.get("source_head").ok_or("history source head")?.clone())
            .map_err(|_| "history source state")?,
    );
    plan.source_witnessed = v
        .get("source_witnessed")
        .and_then(|x| x.as_bool())
        .ok_or("history witness flag")?;
    if plan.receipt(source, &p, evidence, &e)? != raw {
        return Err("history receipt binding mismatch".into());
    }
    plan.verify_bound(source, &p, evidence, &e, Some(adapter))?;
    let prefix = format!("{ns}/audit/");
    let mut events = vec![];
    for (k, v) in &plan.snapshot {
        if k.starts_with(&prefix) {
            let a: LegacyAudit = serde_json::from_str(v).map_err(|_| "history audit decode")?;
            events.push((a.sequence, v.clone()));
        }
    }
    events.sort_by_key(|e| e.0);
    c.witness
        .verify(&WitnessedPages::<BTreeStore>::state(&cp))?;
    let link = HistoryLink {
        source_store: hex::encode(source.objects.store),
        source_head: WitnessedPages::<BTreeStore>::state(current),
        import_head: WitnessedPages::<BTreeStore>::state(&p),
        coordinator_store: hex::encode(c.store.objects.store),
        coordinator_head: WitnessedPages::<BTreeStore>::state(&cp),
        evidence_store: hex::encode(evidence.objects.store),
        evidence_head: WitnessedPages::<BTreeStore>::state(&e),
        receipt_sha256: hash(raw.as_bytes()),
        audit_sha256: hash(encode(&events)?.as_bytes()),
        retained_first: events.first().map(|e| e.0),
        retained_last: events.last().map(|e| e.0),
        retained_count: events.len(),
        legacy_witnessed: plan.source_witnessed,
    };
    Ok(VerifiedHistory { link, events })
}
