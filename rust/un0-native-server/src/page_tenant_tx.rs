//! Isolated tenant catalog: a single signed root is the only visibility authority.
use super::un0_adapter::{Adapter, Op};
use super::*;
use crate::witness::{Head, State};

const CATALOG: &str = "tenant/catalog/v1";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    store: String,
    root: State,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MigrationLink {
    pub source_store: String,
    pub coordinator_store: String,
    pub target_store: String,
    pub destination: String,
    pub active: State,
    pub retired: Head,
    pub audit_hash: String,
    pub audit_count: u64,
}
type Catalog = BTreeMap<String, Entry>;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    generation: u64,
    previous: String,
    actor: String,
    role: String,
    records: BTreeMap<String, u64>,
    request: Option<String>,
    request_hash: Option<String>,
    before: Catalog,
    after: Catalog,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    migration: BTreeMap<String, MigrationLink>,
    // Optional for canonical compatibility with pre-timestamp signed events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_unix: Option<u64>,
}
// Audit projection is internal and read-only; it never writes a legacy ring.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct LegacyAuditDelta{
    pub(super) generation:u64,
    pub(super) table:String,
    pub(super) action:&'static str,
    pub(super) id:u64,
    pub(super) revision:u64,
    pub(super) actor:String,
    pub(super) timestamp_unix:u64,
}
struct Table<'a> {
    store: &'a BTreeStore,
    adapter: &'a Adapter,
}
struct Tenant<'a> {
    authority: &'a WitnessedPages<BTreeStore>,
    tables: BTreeMap<String, Table<'a>>,
}
fn state(p: &Pin) -> State {
    WitnessedPages::<BTreeStore>::state(p)
}
fn pin(s: &State) -> Result<Pin> {
    WitnessedPages::<BTreeStore>::pin(s)
}
fn event_key(n: u64) -> String {
    format!("tenant/audit/{n:016x}")
}

fn request_digest(
    expected: &Pin,
    actor: &str,
    role: &str,
    id: &str,
    ops: &[(String, Op)],
) -> Result<String> {
    if !valid_hash(id)
        || actor.is_empty()
        || actor.len() > 128
        || !matches!(role, "viewer" | "editor" | "owner")
        || !(1..=8).contains(&ops.len())
    {
        return Err("invalid tenant request".into());
    }
    fn values(v: &[un0_core::Value]) -> Result<Vec<Scalar>> {
        if v.len() > 6 {
            return Err("tenant request field quota".into());
        }
        v.iter()
            .map(|v| match v {
                un0_core::Value::Int(n) => Ok(Scalar::Int(*n)),
                un0_core::Value::Bool(b) => Ok(Scalar::Bool(*b)),
                un0_core::Value::Text(s) if s.encode_utf16().count() <= 256 => {
                    Ok(Scalar::Text(s.clone()))
                }
                _ => Err("invalid tenant request value".into()),
            })
            .collect()
    }
    let mut ordered = BTreeMap::new();
    for (name, op) in ops {
        let entry = match op {
            Op::Create(v) => ("create", 0, 0, values(v)?),
            Op::Update(i, r, v) => ("update", *i, *r, values(v)?),
            Op::Delete(i, r) => ("delete", *i, *r, vec![]),
        };
        if ordered.insert(name, entry).is_some() {
            return Err("duplicate tenant request table".into());
        }
    }
    Ok(hash(
        encode(&(state(expected), actor, role, id, ordered))?.as_bytes(),
    ))
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Receipt {
    generation: u64,
    records: BTreeMap<String, u64>,
}
impl Tenant<'_> {
    fn verify_catalog(&self, c: &Catalog) -> Result<()> {
        if self.tables.is_empty() || self.tables.len() > 8 || c.len() != self.tables.len() {
            return Err("tenant catalog cardinality".into());
        }
        let mut ids = BTreeSet::from([self.authority.store.objects.store]);
        for (name, t) in &self.tables {
            let e = c.get(name).ok_or("tenant table missing")?;
            if name != t.adapter.table_name()
                || e.store != hex::encode(t.store.objects.store)
                || !ids.insert(t.store.objects.store)
            {
                return Err("tenant table identity mismatch".into());
            }
            let p = pin(&e.root)?;
            let indexed = Indexed { store: t.store };
            t.store.verify_all(&p)?;
            let (_, next) = t.adapter.evolution_binding(&indexed, &p)?;
            t.adapter.migration_audit(&indexed, &p, next)?;
        }
        Ok(())
    }
    fn load(&self, p: &Pin) -> Result<Catalog> {
        if p.generation == 0
            || self.authority.store.verify_all(p)?
                != usize::try_from(p.generation).map_err(|_| "tenant generation quota")? + 1
        {
            return Err("tenant catalog key count".into());
        }
        let raw = self
            .authority
            .store
            .get(p, CATALOG)?
            .ok_or("tenant catalog absent")?;
        let c: Catalog = decode(&raw)?;
        let e: Event = decode(
            &self
                .authority
                .store
                .get(p, &event_key(p.generation))?
                .ok_or("tenant event absent")?,
        )?;
        if e.generation != p.generation
            || e.after != c
            || self.authority.store.previous(p)?.as_deref() != Some(e.previous.as_str())
        {
            return Err("tenant event mismatch".into());
        }
        self.history(p, None, false)?;
        self.verify_catalog(&c)?;
        Ok(c)
    }

    // Replays the retained audit chain in key order, including all before/after
    // catalog links. The digest binds the exact historical prefix on prepare.
    fn history(
        &self,
        p: &Pin,
        request: Option<&str>,
        omit_last: bool,
    ) -> Result<(String, Option<Event>)> {
        let mut prev = Catalog::new();
        let mut n = 0u64;
        let mut digest = Sha256::new();
        let mut found = None;
        let mut ids = BTreeSet::new();
        self.authority.store.scan_each(p, |k, v| {
            if k == CATALOG {
                return Ok(());
            }
            n = n.checked_add(1).ok_or("tenant audit sequence overflow")?;
            let e: Event = decode(v)?;
            if k != event_key(n)
                || e.generation != n
                || e.before != prev
                || !valid_hash(&e.previous)
            {
                return Err("tenant audit chain mismatch".into());
            }
            if e.timestamp_unix==Some(0){return Err("invalid tenant audit timestamp".into());}
            if n == 1 {
                if e.actor != "bootstrap"
                    || !e.records.is_empty()
                    || e.request.is_some()
                    || e.request_hash.is_some()
                {
                    return Err("invalid tenant bootstrap event".into());
                }
                if !e.migration.is_empty() {
                    if e.migration.len() != e.after.len() {
                        return Err("tenant migration coverage".into());
                    }
                    let mut ids = BTreeSet::from([hex::encode(self.authority.store.objects.store)]);
                    for (name, l) in &e.migration {
                        let entry = e.after.get(name).ok_or("tenant migration table missing")?;
                        if l.destination != hex::encode(self.authority.store.objects.store)
                            || entry.store != l.target_store
                            || entry.root != l.active
                            || l.retired.pending.is_some()
                            || l.audit_count == 0
                            || !valid_hash(&l.audit_hash)
                            || !valid_hash(&l.retired.head)
                        {
                            return Err("tenant migration binding mismatch".into());
                        }
                        pin(&l.retired.state)?;
                        for id in [&l.source_store, &l.coordinator_store, &l.target_store] {
                            if id.len() != 32
                                || hex::decode(id)
                                    .map(|b| hex::encode(b) != *id)
                                    .unwrap_or(true)
                                || !ids.insert(id.clone())
                            {
                                return Err("tenant migration identity collision".into());
                            }
                        }
                    }
                }
            } else {
                if !e.migration.is_empty() {
                    return Err("tenant migration only at bootstrap".into());
                }
                let id = e.request.as_deref().ok_or("tenant request absent")?;
                if !valid_hash(id)
                    || !e.request_hash.as_deref().is_some_and(valid_hash)
                    || !ids.insert(id.to_owned())
                {
                    return Err("invalid or duplicate tenant request".into());
                }
                // Bound memory used for duplicate detection; fail closed.
                if ids.len() > 100_000 {
                    return Err("tenant audit request budget".into());
                }
                if e.records.is_empty()
                    || e.records.len() > 8
                    || e.before.len() != e.after.len()
                    || e.actor.is_empty()
                    || e.actor.len() > 128
                    || !matches!(e.role.as_str(), "viewer" | "editor" | "owner")
                {
                    return Err("invalid tenant audit operation".into());
                }
                for (name, a) in &e.before {
                    let b = e.after.get(name).ok_or("tenant audit table missing")?;
                    if a.store != b.store {
                        return Err("tenant audit store changed".into());
                    }
                    if let Some(id) = e.records.get(name) {
                        if *id == 0
                            || pin(&a.root)?.generation.checked_add(1)
                                != Some(pin(&b.root)?.generation)
                        {
                            return Err("tenant audit lineage".into());
                        }
                    } else if a != b {
                        return Err("unlisted tenant audit change".into());
                    }
                }
                if e.records.keys().any(|k| !e.before.contains_key(k)) {
                    return Err("tenant audit unknown table".into());
                }
                if Some(id) == request {
                    found = Some(e.clone());
                }
            }
            if !omit_last || n != p.generation {
                digest.update((v.len() as u64).to_be_bytes());
                digest.update(v.as_bytes());
            }
            prev = e.after;
            Ok(())
        })?;
        if n != p.generation {
            return Err("tenant audit count mismatch".into());
        }
        let c: Catalog = decode(
            &self
                .authority
                .store
                .get(p, CATALOG)?
                .ok_or("tenant catalog absent")?,
        )?;
        if prev != c {
            return Err("tenant audit terminal mismatch".into());
        }
        Ok((hex::encode(digest.finalize()), found))
    }
    fn submit(
        &self,
        expected: &Pin,
        actor: &str,
        role: &str,
        id: &str,
        ops: Vec<(String, Op)>,
    ) -> Result<Receipt> {
        let fingerprint = request_digest(expected, actor, role, id, &ops)?;
        let matches = |e: &Event| {
            e.request.as_deref() == Some(id)
                && e.request_hash.as_deref() == Some(fingerprint.as_str())
        };
        let h = self
            .authority
            .witness
            .head()?
            .ok_or("missing tenant head")?;
        if let Some(pending) = &h.pending {
            let p = pin(&pending.after)?;
            let e: Event = decode(
                &self
                    .authority
                    .store
                    .get(&p, &event_key(p.generation))?
                    .ok_or("tenant pending event absent")?,
            )?;
            if !matches(&e) {
                return Err("different tenant request pending".into());
            }
            self.resolve(&h, true)?;
            return Ok(Receipt {
                generation: e.generation,
                records: e.records,
            });
        }
        let (p, _) = self.current()?;
        if let Some(e) = self.history(&p, Some(id), false)?.1 {
            if !matches(&e) {
                return Err("tenant request ID conflict".into());
            }
            if self.authority.current()? != p {
                return Err("tenant catalog changed".into());
            }
            return Ok(Receipt {
                generation: e.generation,
                records: e.records,
            });
        }
        let h = self.prepare(expected, actor, role, id, ops)?;
        let p = pin(&h.pending.as_ref().ok_or("tenant prepare absent")?.after)?;
        let e: Event = decode(
            &self
                .authority
                .store
                .get(&p, &event_key(p.generation))?
                .ok_or("tenant event absent")?,
        )?;
        if !matches(&e) {
            return Err("tenant prepared request mismatch".into());
        }
        self.resolve(&h, true)?;
        Ok(Receipt {
            generation: e.generation,
            records: e.records,
        })
    }
    fn legacy_audit_delta(&self,e:&Event)->Result<Vec<LegacyAuditDelta>>{
        let timestamp_unix=e.timestamp_unix.filter(|n|*n>0).ok_or("legacy audit timestamp unavailable")?;
        if e.generation<2||e.records.is_empty(){return Err("legacy audit business event required".into());}
        let mut out=Vec::new();
        for(name,id) in &e.records{
            let table=self.tables.get(name).ok_or("legacy audit table missing")?;
            let a=e.before.get(name).ok_or("legacy audit prior entry missing")?;
            let b=e.after.get(name).ok_or("legacy audit next entry missing")?;
            if a.store!=b.store||a.store!=hex::encode(table.store.objects.store)||*id==0||*id>4096{
                return Err("legacy audit identity or ID quota".into());
            }
            let x=pin(&a.root)?;let y=pin(&b.root)?;
            if x.generation.checked_add(1)!=Some(y.generation)||table.store.previous(&y)?.as_deref()!=Some(x.digest.as_str()){
                return Err("legacy audit table lineage".into());
            }
            let indexed=Indexed{store:table.store};
            let schema=table.adapter.evolution_schema();
            // Verify every row and index at each historic pin; do not infer
            // an operation from an unauthenticated summary or discard rows.
            let snapshot=|p:&Pin|->Result<(u64,BTreeMap<u64,Row>)>{
                let(_,next)=table.adapter.evolution_binding(&indexed,p)?;
                let(count,_)=table.adapter.migration_audit(&indexed,p,next)?;
                if next>4097||count>32{return Err("legacy audit historic quota".into());}
                let mut rows=BTreeMap::new();
                table.store.scan_each(p,|k,v|{
                    if k.starts_with("row/"){
                        let r:Row=decode(v)?;
                        check_row(&schema,&r)?;
                        if k!=row_key(r.id)||r.id>=next||r.id>4096||r.revision>1_000_000||rows.insert(r.id,r).is_some(){
                            return Err("legacy audit row mismatch".into());
                        }
                    }
                    Ok(())
                })?;
                if rows.len()!=count{return Err("legacy audit row count".into());}
                Ok((next,rows))
            };
            let(nx,mut old)=snapshot(&x)?;let(ny,mut new)=snapshot(&y)?;
            let prior=old.remove(id);let after=new.remove(id);
            if old!=new{return Err("legacy audit unlisted row change".into());}
            let(action,revision)=match(prior,after){
                (None,Some(r)) if r.revision==1&&*id==nx&&nx.checked_add(1)==Some(ny)=>("create",1),
                (Some(a),Some(b)) if nx==ny&&a.revision.checked_add(1)==Some(b.revision)=>("update",b.revision),
                (Some(a),None) if nx==ny&&a.revision<1_000_000=>("delete",a.revision),
                _=>return Err("legacy audit operation or allocator mismatch".into()),
            };
            out.push(LegacyAuditDelta{generation:e.generation,table:name.clone(),action,id:*id,revision,actor:e.actor.clone(),timestamp_unix});
        }
        Ok(out)
    }
    // Read a complete suffix of a verified signed current catalog. Match the
    // caller's original anchor to the actual immutable manifest ancestry.
    fn legacy_audit_suffix(&self,anchor:&Pin,expected:&Pin)->Result<Vec<LegacyAuditDelta>>{
        let(p,_)=self.current()?;
        if &p!=expected||anchor.generation==0||anchor.generation>p.generation{
            return Err("legacy audit suffix pin mismatch".into());
        }
        let mut at=p.clone();
        let mut batches=Vec::new();
        while at.generation>anchor.generation{
            let k=event_key(at.generation);
            let raw=self.authority.store.get(&p,&k)?.ok_or("legacy audit event absent")?;
            let e:Event=decode(&raw)?;
            if e.generation!=at.generation||self.authority.store.get(&at,&k)?.as_deref()!=Some(raw.as_str())||self.authority.store.previous(&at)?.as_deref()!=Some(e.previous.as_str()){
                return Err("legacy audit authority lineage".into());
            }
            batches.push(self.legacy_audit_delta(&e)?);
            at=Pin{generation:at.generation-1,digest:e.previous};
        }
        if &at!=anchor{return Err("legacy audit anchor mismatch".into());}
        self.load(anchor)?;
        if self.authority.current()?!=p{return Err("legacy audit catalog changed".into());}
        batches.reverse();
        Ok(batches.into_iter().flatten().collect())
    }
    fn current(&self) -> Result<(Pin, Catalog)> {
        let p = self.authority.current()?;
        let c = self.load(&p)?;
        if self.authority.current()? != p {
            return Err("tenant catalog changed".into());
        }
        Ok((p, c))
    }

    #[cfg(feature = "d0s-v4-lab")]
    fn read_table(
        &self,
        name: &str,
        role: &str,
        after: u32,
        query: &str,
    ) -> Result<(Pin, Vec<crate::app::PublicRow>, Option<u32>)> {
        let t = self.tables.get(name).ok_or("unknown tenant table")?;
        let (p, c) = self.current()?;
        let active = pin(&c.get(name).ok_or("missing tenant table")?.root)?;
        let (rows, next) =
            t.adapter
                .runtime_rows(&Indexed { store: t.store }, &active, role, after, query)?;
        if self.authority.current()? != p {
            return Err("tenant catalog changed during read".into());
        }
        Ok((p, rows, next))
    }
    #[cfg(feature = "d0s-v4-lab")]
    fn read_view(
        &self,
        name: &str,
        role: &str,
        after: u32,
        query: &str,
    ) -> Result<(
        Pin,
        Vec<crate::app::PublicRow>,
        Option<u32>,
        Option<(String, un0_core::RecordSet)>,
    )> {
        let t = self.tables.get(name).ok_or("unknown tenant table")?;
        let (p, c) = self.current()?;
        let active = pin(&c.get(name).ok_or("missing tenant table")?.root)?;
        let lt = Indexed { store: t.store };
        let (rows, next) = t.adapter.runtime_rows(&lt, &active, role, after, query)?;
        let view = if let Some((alias, plan)) = t.adapter.join_view() {
            let join = plan.join.as_ref().ok_or("missing catalog JOIN")?;
            let right = self
                .tables
                .get(&join.table)
                .ok_or("missing catalog JOIN table")?;
            if join.table == name {
                return Err("catalog self JOIN denied".into());
            }
            let rp = pin(&c.get(&join.table).ok_or("missing catalog JOIN root")?.root)?;
            let rt = Indexed { store: right.store };
            right.adapter.runtime_authorize_read(role)?;
            let left = t.adapter.runtime_snapshot(&lt, &active, role)?;
            let joined = if right.adapter.supports_join_lookup(&join.right_key) {
                plan.execute_native_index_join(
                    &left,
                    &right.adapter.runtime_field_defs(),
                    |value| {
                        right
                            .adapter
                            .runtime_join_lookup(&rt, &rp, role, &join.right_key, value)
                    },
                )?
            } else {
                let rr = right.adapter.runtime_snapshot(&rt, &rp, role)?;
                plan.execute_native_join(&left, &rr)?
            };

            Some((alias.into(), joined))
        } else {
            t.adapter.runtime_view(&lt, &active, role)?
        };
        if self.authority.current()? != p {
            return Err("tenant catalog changed during read".into());
        }
        Ok((p, rows, next, view))
    }
    fn init(&self, c: Catalog) -> Result<Pin> {
        self.init_linked(c, BTreeMap::new())
    }
    fn init_linked(&self, c: Catalog, migration: BTreeMap<String, MigrationLink>) -> Result<Pin> {
        self.verify_catalog(&c)?;
        let head = self
            .authority
            .witness
            .head()?
            .ok_or("tenant authority not enrolled")?;
        if let Some(pending) = &head.pending {
            if migration.is_empty() {
                return Err("tenant bootstrap pending".into());
            }
            let prior = pin(&pending.before)?;
            let next = pin(&pending.after)?;
            if prior.generation != 0 || next.generation != 1 {
                return Err("different tenant bootstrap pending".into());
            }
            let e: Event = decode(
                &self
                    .authority
                    .store
                    .get(&next, &event_key(1))?
                    .ok_or("tenant bootstrap event missing")?,
            )?;
            if e.after != c || e.migration != migration {
                return Err("tenant bootstrap pending mismatch".into());
            }
            return self.resolve(&head, true);
        }
        let p = self.authority.current()?;
        if p.generation != 0 {
            if migration.is_empty() {
                return Err("tenant already initialized".into());
            }
            self.load(&p)?;
            let e: Event = decode(
                &self
                    .authority
                    .store
                    .get(&p, &event_key(1))?
                    .ok_or("tenant bootstrap event missing")?,
            )?;
            if e.after != c || e.migration != migration {
                return Err("tenant bootstrap already differs".into());
            }
            if self.authority.current()? != p {
                return Err("tenant catalog changed".into());
            }
            return Ok(p);
        }
        if self.authority.store.verify_all(&p)? != 0 {
            return Err("tenant genesis invalid".into());
        }
        let e = Event {
            generation: 1,
            previous: p.digest.clone(),
            actor: "bootstrap".into(),
            role: "owner".into(),
            records: BTreeMap::new(),
            request: None,
            request_hash: None,
            before: BTreeMap::new(),
            after: c.clone(),
            migration,
            timestamp_unix: None,
        };
        let h = self.authority.prepare(
            &p,
            vec![
                Mutation::Put(CATALOG.into(), encode(&c)?),
                Mutation::Put(event_key(1), encode(&e)?),
            ],
        )?;
        self.resolve(&h, true)
    }
    fn prepare(
        &self,
        expected: &Pin,
        actor: &str,
        role: &str,
        request: &str,
        ops: Vec<(String, Op)>,
    ) -> Result<Head> {
        let fingerprint = request_digest(expected, actor, role, request, &ops)?;
        if actor.is_empty()
            || actor.len() > 128
            || !matches!(role, "viewer" | "editor" | "owner")
            || ops.is_empty()
            || ops.len() > 8
        {
            return Err("tenant operation quota".into());
        }
        let (p, before) = self.current()?;
        if &p != expected {
            return Err("stale tenant catalog".into());
        }
        if self.history(&p, Some(request), false)?.1.is_some() {
            return Err("tenant request already committed".into());
        }
        let mut after = before.clone();
        let mut records = BTreeMap::new();
        for (name, op) in ops {
            if records.contains_key(&name) {
                return Err("duplicate tenant operation table".into());
            }
            let t = self.tables.get(&name).ok_or("unknown tenant table")?;
            let entry = before.get(&name).ok_or("tenant table absent")?;
            let old = pin(&entry.root)?;
            let indexed = Indexed { store: t.store };
            let (id, changes) = t.adapter.plan(&indexed, &old, actor, role, op)?;
            let candidate = t.store.stage(&old, changes)?;
            after.get_mut(&name).ok_or("tenant table absent")?.root = state(&candidate);
            records.insert(name, id);
        }
        self.verify_catalog(&after)?;
        let generation = p
            .generation
            .checked_add(1)
            .ok_or("tenant generation overflow")?;
        let timestamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"invalid runtime clock")?.as_secs();
        if timestamp==0{return Err("invalid runtime clock".into());}
        let e = Event {
            generation,
            previous: p.digest.clone(),
            actor: actor.into(),
            role: role.into(),
            records,
            request: Some(request.into()),
            request_hash: Some(fingerprint),
            before,
            after: after.clone(),
            migration: BTreeMap::new(),
            timestamp_unix: Some(timestamp),
        };
        self.authority.prepare(
            &p,
            vec![
                Mutation::Put(CATALOG.into(), encode(&after)?),
                Mutation::Put(event_key(generation), encode(&e)?),
            ],
        )
    }
    fn resolve(&self, expected: &Head, commit: bool) -> Result<Pin> {
        let h = self
            .authority
            .witness
            .head()?
            .ok_or("missing tenant head")?;
        if &h != expected {
            return Err("stale tenant pending".into());
        }
        let pending = h.pending.as_ref().ok_or("tenant prepare absent")?;
        let before = pin(&pending.before)?;
        let after = pin(&pending.after)?;
        if !commit {
            if before.generation > 0 {
                self.load(&before)?;
            } else if self.authority.store.verify_all(&before)? != 0 {
                return Err("invalid tenant genesis".into());
            }
            return self.authority.resolve(&h, false);
        }
        let next = self.load(&after)?;
        let e: Event = decode(
            &self
                .authority
                .store
                .get(&after, &event_key(after.generation))?
                .ok_or("tenant event absent")?,
        )?;
        if before.generation == 0 {
            if e.generation != 1
                || !e.before.is_empty()
                || !e.records.is_empty()
                || e.actor != "bootstrap"
                || self.authority.store.verify_all(&before)? != 0
            {
                return Err("tenant bootstrap mismatch".into());
            }
        } else {
            let old = self.load(&before)?;
            if self.history(&before, None, false)?.0 != self.history(&after, None, true)?.0 {
                return Err("tenant historical prefix changed".into());
            }
            if e.before != old
                || e.records.is_empty()
                || e.records.len() > 8
                || e.actor.is_empty()
                || e.actor.len() > 128
                || !matches!(e.role.as_str(), "viewer" | "editor" | "owner")
            {
                return Err("tenant event predecessor mismatch".into());
            }
            for (name, t) in &self.tables {
                let a = &old[name];
                let b = &next[name];
                if a.store != b.store {
                    return Err("tenant store changed".into());
                }
                if let Some(id) = e.records.get(name) {
                    let x = pin(&a.root)?;
                    let y = pin(&b.root)?;
                    if *id == 0
                        || x.generation.checked_add(1) != Some(y.generation)
                        || t.store.previous(&y)?.as_deref() != Some(x.digest.as_str())
                    {
                        return Err("tenant candidate lineage".into());
                    }
                } else if a != b {
                    return Err("unlisted tenant change".into());
                }
            }
            if e.records.keys().any(|n| !self.tables.contains_key(n)) {
                return Err("unknown event table".into());
            }
        }
        self.authority.resolve(&h, true)
    }
}
// Offline reverse projection inputs must begin at exactly the imported roots.
pub(super) fn reverse_catalog_inputs(
    authority:&WitnessedPages<BTreeStore>,
    imported:&BTreeMap<String,(&BTreeStore,&Adapter,Pin)>,
    anchor:&Pin,expected:&Pin
)->Result<(BTreeMap<String,Pin>,Vec<LegacyAuditDelta>)>{
    if anchor.generation!=1{return Err("reverse catalog import anchor required".into());}
    let t=Tenant{authority,tables:imported.iter().map(|(name,(store,adapter,_))|(name.clone(),Table{store,adapter})).collect()};
    let initial:Catalog=imported.iter().map(|(name,(store,_,p))|(name.clone(),Entry{store:hex::encode(store.objects.store),root:state(p)})).collect();
    if t.load(anchor)?!=initial{return Err("reverse catalog imported roots mismatch".into());}
    let deltas=t.legacy_audit_suffix(anchor,expected)?;
    let(p,active)=t.current()?;
    if &p!=expected{return Err("reverse catalog changed".into());}
    let pins=active.into_iter().map(|(name,e)|Ok((name,pin(&e.root)?))).collect::<Result<BTreeMap<_,_>>>()?;
    Ok((pins,deltas))
}
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(super) fn fixture_import_catalog(
    authority:&WitnessedPages<BTreeStore>,
    imported:&BTreeMap<String,(&BTreeStore,&Adapter,Pin)>
)->Result<(Pin,Pin)>{
    use un0_core::Value;
    let t=Tenant{authority,tables:imported.iter().map(|(name,(store,adapter,_))|(name.clone(),Table{store,adapter})).collect()};
    let initial=imported.iter().map(|(name,(store,_,p))|(name.clone(),Entry{store:hex::encode(store.objects.store),root:state(p)})).collect();
    authority.enroll()?;
    let anchor=t.init(initial)?;
    t.submit(&anchor,"alice","owner",&"a".repeat(64),vec![("inventory".into(),Op::Update(2,1,vec![Value::Int(17)])),("orders".into(),Op::Create(vec![Value::Int(23)]))])?;
    let p=t.current()?.0;
    t.submit(&p,"alice","owner",&"b".repeat(64),vec![("orders".into(),Op::Delete(5,1))])?;
    Ok((anchor,t.current()?.0))
}
#[cfg(test)]
pub(crate) fn tenant_tx_probe(root: &Path, binding: Binding) -> Result<()> {
    use un0_core::Value;
    let raw = r#"table inventory = recordset("quantity:int") {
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
      permit "write" "owner"
      permit "delete" "owner"
      on get { let linked = select orders join inventory on orders.quantity = inventory.quantity rows linked }
    }"#;
    let a = Adapter::parse_selected(raw, &["quantity"], Some("inventory"))?;
    let b = Adapter::parse_selected(raw, &["quantity"], Some("orders"))?;
    for n in ["inventory", "orders", "catalog"] {
        fs::create_dir(root.join(n)).map_err(|_| "tenant fixture directory")?;
    }
    let sa = BTreeStore::open(&root.join("inventory"), [189; 16], &[190; 32])?;
    let sb = BTreeStore::open(&root.join("orders"), [190; 16], &[191; 32])?;
    let open = || {
        WitnessedPages::open(
            BTreeStore::open(&root.join("catalog"), [188; 16], &[192; 32])?,
            binding.clone(),
        )
    };
    let init = |s: &BTreeStore, a: &Adapter| -> Result<Pin> {
        let p = s.genesis()?;
        let t = Indexed { store: s };
        let schema = a.evolution_schema();
        let mut m = t.init_plan(&p, &schema)?;
        m.push(a.migration_metadata(a.table_name(), &schema, 1)?);
        let p = s.stage(&p, m)?;
        let (_, m) = a.plan(&t, &p, "fixture", "owner", Op::Create(vec![Value::Int(10)]))?;
        s.stage(&p, m)
    };
    let pa = init(&sa, &a)?;
    let pb = init(&sb, &b)?;
    let catalog = BTreeMap::from([
        (
            "inventory".into(),
            Entry {
                store: hex::encode(sa.objects.store),
                root: state(&pa),
            },
        ),
        (
            "orders".into(),
            Entry {
                store: hex::encode(sb.objects.store),
                root: state(&pb),
            },
        ),
    ]);
    let tables = || {
        BTreeMap::from([
            (
                "inventory".into(),
                Table {
                    store: &sa,
                    adapter: &a,
                },
            ),
            (
                "orders".into(),
                Table {
                    store: &sb,
                    adapter: &b,
                },
            ),
        ])
    };
    let c = open()?;
    c.enroll()?;
    let t = Tenant {
        authority: &c,
        tables: tables(),
    };
    let p = t.init(catalog.clone())?;
    let ops = || {
        vec![
            ("inventory".into(), Op::Update(1, 1, vec![Value::Int(7)])),
            ("orders".into(), Op::Create(vec![Value::Int(3)])),
        ]
    };
    assert!(
        t.prepare(&p, "alice", "editor", &"a".repeat(64), ops())
            .is_err()
    );
    assert_eq!(t.current()?.1, catalog);
    let pending = t.prepare(&p, "alice", "owner", &"b".repeat(64), ops())?;
    assert!(t.current().is_err());
    assert!(
        t.prepare(&p, "alice", "owner", &"b".repeat(64), ops())
            .is_err()
    );
    let bootstrap_raw=c.store.get(&p,&event_key(1))?.ok_or("fixture bootstrap missing")?;
    let bootstrap:Event=decode(&bootstrap_raw)?;
    assert_eq!(bootstrap.timestamp_unix,None);
    assert!(!bootstrap_raw.contains("timestamp_unix"));
    assert_eq!(encode(&bootstrap)?,bootstrap_raw);
    let candidate = t.load(&pin(&pending.pending.as_ref().unwrap().after)?)?;
    let file = sb.objects.object(&pin(&candidate["orders"].root)?.digest)?;
    let bytes = fs::read(&file).map_err(|_| "fixture read")?;
    fs::remove_file(&file).map_err(|_| "fixture remove")?;
    assert!(t.resolve(&pending, true).is_err());
    assert_eq!(c.witness.head()?.as_ref(), Some(&pending));
    assert_eq!(t.resolve(&pending, false)?, p);
    assert_eq!(t.current()?.1, catalog);
    fs::write(&file, bytes).map_err(|_| "fixture restore")?;
    let pending = t.prepare(&p, "alice", "owner", &"b".repeat(64), ops())?;
    drop(t);
    drop(c);
    let c = open()?;
    let t = Tenant {
        authority: &c,
        tables: tables(),
    };
    assert!(
        t.submit(&p, "alice", "owner", &"c".repeat(64), ops())
            .is_err()
    );
    let receipt = t.submit(&p, "alice", "owner", &"b".repeat(64), ops())?;
    let committed = t.current()?.0;
    let saved_event:Event=decode(&c.store.get(&committed,&event_key(committed.generation))?.ok_or("fixture event missing")?)?;
    assert!(saved_event.timestamp_unix.is_some_and(|n|n>0));
    let mut historical=saved_event.clone();
    historical.timestamp_unix=None;
    let historical_raw=encode(&historical)?;
    assert!(!historical_raw.contains("timestamp_unix"));
    assert_eq!(decode::<Event>(&historical_raw)?,historical);
    assert_eq!(c.store.get(&committed,&event_key(1))?.as_deref(),Some(bootstrap_raw.as_str()));
    assert_eq!(receipt.generation, committed.generation);
    assert_eq!(receipt.records["orders"], 2);
    assert_eq!(
        t.submit(&p, "alice", "owner", &"b".repeat(64), ops())?,
        receipt
    );
    assert!(
        t.submit(&p, "other", "owner", &"b".repeat(64), ops())
            .is_err()
    );
    assert!(t.resolve(&pending, true).is_err());
    let (cp, active) = t.current()?;
    let repeated:Event=decode(&c.store.get(&cp,&event_key(cp.generation))?.ok_or("fixture replay event missing")?)?;
    assert_eq!(repeated,saved_event);
    println!("D0S_SIGNED_AUDIT_TIMESTAMP_LEGACY_ENCODING_REPLAY_PASS");
    assert_eq!(cp, committed);
    let at = Indexed { store: &sa };
    let bt = Indexed { store: &sb };
    let ar = at
        .row(&pin(&active["inventory"].root)?, &a.evolution_schema(), 1)?
        .unwrap();
    assert_eq!(ar.revision, 2);
    assert_eq!(ar.values, vec![Scalar::Int(7)]);
    let br = bt
        .row(&pin(&active["orders"].root)?, &b.evolution_schema(), 2)?
        .unwrap();
    assert_eq!(br.values, vec![Scalar::Int(3)]);
    assert_eq!(
        b.evolution_binding(&bt, &pin(&active["orders"].root)?)?.1,
        3
    );
    assert!(
        t.prepare(&p, "alice", "owner", &"b".repeat(64), ops())
            .is_err()
    );
    assert!(
        t.prepare(&cp, "alice", "owner", &"c".repeat(64), ops())
            .is_err()
    );
    assert_eq!(t.current()?.0, cp);
    let more = || {
        vec![
            ("inventory".into(), Op::Update(1, 2, vec![Value::Int(6)])),
            ("orders".into(), Op::Create(vec![Value::Int(1)])),
        ]
    };
    let second = t.submit(&cp, "alice", "owner", &"d".repeat(64), more())?;
    assert_eq!(second.records["orders"], 3);
    assert_eq!(
        t.submit(&p, "alice", "owner", &"b".repeat(64), ops())?,
        receipt
    );
    assert_eq!(t.current()?.0.generation, 3);

    assert!(
        t.submit(
            &p,
            "alice",
            "owner",
            &"b".repeat(64),
            vec![
                ("inventory".into(), Op::Update(1, 1, vec![Value::Int(8)])),
                ("orders".into(), Op::Create(vec![Value::Int(3)]))
            ]
        )
        .is_err()
    );
    let (p3, old) = t.current()?;
    let single = || vec![("orders".into(), Op::Create(vec![Value::Int(6)]))];
    let third = t.submit(&p3, "alice", "owner", &"e".repeat(64), single())?;
    assert_eq!(third.records["orders"], 4);
    let (p4, new) = t.current()?;
    assert_eq!(p4.generation, 4);
    assert_eq!(old["inventory"], new["inventory"]);
    assert_eq!(
        t.submit(&p3, "alice", "owner", &"e".repeat(64), single())?,
        third
    );
    let audit=t.legacy_audit_suffix(&p,&p4)?;
    assert_eq!(audit.len(),5);
    assert_eq!((audit[0].table.as_str(),audit[0].action,audit[0].id,audit[0].revision),("inventory","update",1,2));
    assert_eq!((audit[1].table.as_str(),audit[1].action,audit[1].id,audit[1].revision),("orders","create",2,1));
    assert_eq!(audit[0].timestamp_unix,saved_event.timestamp_unix.unwrap());
    assert_eq!(audit[4].id,4);
    assert!(t.legacy_audit_delta(&historical).is_err());
    let false_anchor=Pin{generation:p.generation,digest:"a".repeat(64)};
    assert!(t.legacy_audit_suffix(&false_anchor,&p4).is_err());
    let deletion=t.prepare(&p4,"alice","owner",&"f".repeat(64),vec![("orders".into(),Op::Delete(4,1))])?;
    let pending_pin=pin(&deletion.pending.as_ref().unwrap().after)?;
    let deletion_event:Event=decode(&c.store.get(&pending_pin,&event_key(pending_pin.generation))?.ok_or("fixture deletion event missing")?)?;
    let delta=t.legacy_audit_delta(&deletion_event)?;
    assert_eq!((delta[0].action,delta[0].id,delta[0].revision),("delete",4,1));
    assert!(t.legacy_audit_suffix(&p,&p4).is_err());
    assert_eq!(t.resolve(&deletion,false)?,p4);
    assert_eq!(t.legacy_audit_suffix(&p,&p4)?,audit);
    println!("D0S_LEGACY_AUDIT_SIGNED_SUFFIX_OPERATION_REVISION_AND_ABORT_PASS");
    #[cfg(feature = "d0s-v4-lab")]
    {
        let (rp, rows, next) = t.read_table("orders", "viewer", 0, "")?;
        assert_eq!(rp, p4);
        assert_eq!(rows.len(), 4);
        assert!(next.is_none());
        assert_eq!(rows[3].values, vec![Value::Int(6)]);
        assert!(t.read_table("orders", "invalid", 0, "").is_err());
        assert!(t.read_table("unknown", "owner", 0, "").is_err());
        let (_, rows, _) = t.read_table("inventory", "viewer", 0, "")?;
        assert_eq!(rows[0].values, vec![Value::Int(6)]);
    }

    #[cfg(feature = "d0s-v4-lab")]
    {
        drop(t);
        let runtime = TenantRuntime {
            authority: c,
            tables: BTreeMap::from([("inventory".into(), (sa, a)), ("orders".into(), (sb, b))]),
        };
        // The HTTP boundary needs only a signed pin for its two comparisons.
        // The actual read still performs the entire catalog/table audit.
        let old = std::time::Instant::now();
        for _ in 0..5 {
            runtime.controller().current()?;
        }
        let full = old.elapsed();
        let new = std::time::Instant::now();
        for _ in 0..5 {
            runtime.authority.current()?;
        }
        let fence = new.elapsed();
        println!(
            "D0S_CATALOG_TICKET_BENCH full_us={} fence_us={}",
            full.as_micros(),
            fence.as_micros()
        );
        let base = root.join("http-root");
        crate::registry::Root::create(&base)?;
        let registry = crate::registry::Root::open(&base)?;
        registry.create_tenant("lab")?;
        let tenant = registry.tenant("lab")?;
        assert!(tenant.data.snapshot()?.is_empty());

        drop(runtime);
        let lab = tenant.base.join("d0s-v4-lab");
        fs::create_dir(&lab).map_err(|_| "fixture lab dir")?;
        fs::write(lab.join("app.un0"), raw).map_err(|_| "fixture source")?;
        let key = |p: &Path, k: &[u8; 32]| -> Result<()> {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            use std::io::Write;
            o.open(p)
                .and_then(|mut f| f.write_all(k))
                .map_err(|_| "fixture key write".into())
        };
        fs::rename(root.join("catalog"), lab.join("authority"))
            .map_err(|_| "fixture catalog move")?;
        key(&lab.join("authority.key"), &[192; 32])?;
        for (name, k) in [("inventory", 190u8), ("orders", 191u8)] {
            let dir = lab.join(format!("table-{name}"));
            fs::create_dir(&dir).map_err(|_| "fixture table dir")?;
            fs::rename(root.join(name), dir.join("data")).map_err(|_| "fixture table move")?;
            key(&dir.join("data.key"), &[k; 32])?;
        }
        let signer = lab.join("signer.key");
        let token = lab.join("token");
        fs::copy(&binding.signer_key, &signer).map_err(|_| "fixture signer copy")?;
        fs::copy(&binding.token_file, &token).map_err(|_| "fixture token copy")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&signer, &token] {
                fs::set_permissions(p, fs::Permissions::from_mode(0o600))
                    .map_err(|_| "fixture key permissions")?;
            }
        }
        let config = lab.join("catalog.json");
        let cfg = serde_json::json!({"tenant":"lab","authority_store":hex::encode([188;16]),"witness":{"mode":binding.mode,"stream":binding.stream,"endpoint":binding.endpoint,"signer_key":signer,"token_file":token,"receipt_public_key":binding.receipt_public_key,"tls_ca_file":null},"tables":{"inventory":{"store":hex::encode([189;16]),"indexes":["quantity"]},"orders":{"store":hex::encode([190;16]),"indexes":["quantity"]}}});
        let write = |cfg: &serde_json::Value| -> Result<()> {
            fs::write(
                &config,
                serde_json::to_vec(cfg).map_err(|_| "fixture config encode")?,
            )
            .map_err(|_| "fixture config write".into())
        };
        assert!(TenantRuntime::layout_present(&tenant.base)?);
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        write(&cfg)?;
        assert!(TenantRuntime::open_lab(&tenant.base, "wrong").is_err());
        let mut bad = cfg.clone();
        bad["tables"]["orders"]["store"] = bad["tables"]["inventory"]["store"].clone();
        write(&bad)?;
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        write(&cfg)?;
        fs::write(lab.join("runtime.json"), "{}").map_err(|_| "fixture conflict")?;
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        fs::remove_file(lab.join("runtime.json")).map_err(|_| "fixture conflict remove")?;
        fs::write(lab.join("app.un0"), format!("{raw}\n")).map_err(|_| "fixture changed source")?;
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        fs::write(lab.join("app.un0"), raw).map_err(|_| "fixture source restore")?;
        assert!(tenant.require_legacy_backend().is_err());
        let binding=tenant.catalog_binding(false)?;
        let mut changed=fs::read(&config).map_err(|_|"fixture config read")?;
        changed.push(b' ');
        fs::write(&config,&changed).map_err(|_|"fixture config change")?;
        assert!(TenantRuntime::open_lab_bound(&tenant.base,"lab",false,&binding).is_err());
        write(&cfg)?;
        let (loaded,runtime)=TenantRuntime::open_lab_bound(&tenant.base,"lab",false,&binding)?;
        println!("D0S_FLAT_CATALOG_LOADED_CONFIG_BINDING_PASS");
        assert_eq!(loaded, raw);
        assert_eq!(
            runtime.current_ticket()?,
            format!("{}:{}", p4.generation, p4.digest)
        );
        println!("D0S_CATALOG_DISK_STARTUP_NO_FALLBACK_PASS");

        let backup = root.join("catalog-backup");
        assert!(crate::instance_backup::backup(&base, &root.join("incomplete-legacy")).is_err());
        let total = crate::catalog_backup::backup(&tenant.base, "lab", &backup)?;
        assert!(total > 0);
        assert!(crate::catalog_backup::backup(&tenant.base, "lab", &backup).is_err());
        assert!(!backup.join("authority.key").exists());
        assert!(!backup.join("signer.key").exists());
        let object = lab.join("authority").join(&p4.digest);
        let archive = backup.join("authority").join(&p4.digest);
        let bytes = fs::read(&archive).map_err(|_| "fixture archive read")?;
        drop(runtime);
        fs::remove_file(&object).map_err(|_| "fixture remove page")?;
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        fs::write(&archive, b"corrupt fixture").map_err(|_| "fixture corrupt backup")?;
        assert!(crate::catalog_backup::restore(&tenant.base, "lab", &backup).is_err());
        assert!(!object.exists());
        fs::write(&archive, &bytes).map_err(|_| "fixture restore backup")?;
        assert_eq!(
            crate::catalog_backup::restore(&tenant.base, "lab", &backup)?,
            1
        );
        assert_eq!(
            crate::catalog_backup::restore(&tenant.base, "lab", &backup)?,
            0
        );
        let (loaded, runtime) = TenantRuntime::open_lab(&tenant.base, "lab")?;
        assert_eq!(
            runtime.current_ticket()?,
            format!("{}:{}", p4.generation, p4.digest)
        );
        println!("D0S_CATALOG_PAGE_BACKUP_RESTORE_MISSING_PASS objects={total}");

        let kit = root.join("private-catalog-recovery");
        let kit_count = crate::catalog_backup::export_recovery(&tenant.base, "lab", &kit)?;
        assert!(kit_count > 0);
        let quarantined = root.join("quarantined-catalog");
        drop(runtime);
        fs::rename(&lab, &quarantined).map_err(|_| "fixture quarantine catalog")?;
        assert!(TenantRuntime::open_lab(&tenant.base, "lab").is_err());
        assert!(
            crate::catalog_backup::restore_layout(&tenant.base, "lab", &backup, &backup).is_err()
        );
        assert!(!lab.exists());
        assert_eq!(
            crate::catalog_backup::restore_layout(&tenant.base, "lab", &backup, &kit)?,
            total
        );
        assert!(crate::catalog_backup::restore_layout(&tenant.base, "lab", &backup, &kit).is_err());
        let (loaded, runtime) = TenantRuntime::open_lab(&tenant.base, "lab")?;
        assert_eq!(
            runtime.current_ticket()?,
            format!("{}:{}", p4.generation, p4.digest)
        );
        println!(
            "D0S_CATALOG_COMPLETE_LAYOUT_RECOVERY_PASS objects={total} private_files={kit_count}"
        );
        let apps = crate::app::Applications::new_tenant_catalog(loaded, tenant.data, runtime)?;
        assert!(apps.initialize().is_err());
        let orders = apps.route("/orders").ok_or("catalog orders route")?;
        let (_, out) = apps.read_view(orders, "alice", "viewer", "")?;
        assert_eq!(out.query_views.len(), 1);
        assert_eq!(out.query_views[0].1.rows.len(), 1);
        assert_eq!(
            out.query_views[0].1.rows[0].values,
            vec![Value::Int(6), Value::Int(6)]
        );
        println!("D0S_CATALOG_JOIN_COMMON_PIN_PASS");
        let app = apps.route("/inventory").ok_or("catalog route")?;
        assert!(
            app.change(
                &apps,
                "alice",
                "owner",
                "create",
                0,
                0,
                vec![Value::Int(11)]
            )
            .is_err()
        );
        crate::http::lab_http_probe(&registry, "lab", &tenant.identity, &apps)?;
        assert!(registry.tenant("lab")?.data.snapshot()?.is_empty());
    }
    println!("D0S_TENANT_SINGLE_CRUD_SHARED_AUTHORITY_PASS");
    println!("D0S_TENANT_REQUEST_REPLAY_HISTORY_PASS");
    println!("D0S_TENANT_ATOMIC_TWO_TABLE_ABORT_RESTART_PASS");
    Ok(())
}

#[cfg(feature = "d0s-v4-lab")]
pub(crate) struct TenantRuntime {
    authority: WitnessedPages<BTreeStore>,
    tables: BTreeMap<String, (BTreeStore, Adapter)>,
}
#[cfg(feature = "d0s-v4-lab")]
impl TenantRuntime {
    /// Existing, pre-provisioned catalog only. Never initializes, enrolls or
    /// falls back to the individual-table runtime on a malformed config.
    pub(crate) fn open_lab(base: &Path, tenant: &str) -> Result<(String, Self)> {
        Self::open_lab_mode(base, tenant, false, None)
    }
    #[cfg(test)]
    pub(crate) fn initialize_lab(base: &Path, tenant: &str) -> Result<(String, Self)> {
        Self::open_lab_mode(base, tenant, true, None)
    }
    pub(crate) fn open_lab_bound(base: &Path, tenant: &str, initialize: bool, binding: &str) -> Result<(String, Self)> {
        Self::open_lab_mode(base, tenant, initialize, Some(binding))
    }
    fn open_lab_mode(base: &Path, tenant: &str, initialize: bool, binding: Option<&str>) -> Result<(String, Self)> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TableConfig {
            store: String,
            indexes: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            tenant: String,
            authority_store: String,
            witness: Binding,
            tables: BTreeMap<String, TableConfig>,
        }
        fn inside(root: &Path, p: &Path, dir: bool) -> Result<PathBuf> {
            if !p.is_absolute() {
                return Err("catalog absolute path required".into());
            }
            let m = fs::symlink_metadata(p).map_err(|_| "catalog path missing")?;
            if m.file_type().is_symlink() || if dir { !m.is_dir() } else { !m.is_file() } {
                return Err("catalog path type".into());
            }
            let canonical = fs::canonicalize(p).map_err(|_| "catalog canonical path")?;
            if canonical == root || !canonical.starts_with(root) {
                return Err("catalog path escapes root".into());
            }
            Ok(canonical)
        }
        fn absent(p: &Path) -> Result<()> {
            match fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => Err("mixed catalog and per-table layout".into()),
            }
        }
        fn id(s: &str) -> Result<[u8; 16]> {
            let id: [u8; 16] = hex::decode(s)
                .map_err(|_| "catalog store id")?
                .try_into()
                .map_err(|_| "catalog store id length")?;
            if hex::encode(id) != s {
                return Err("catalog store id canonical".into());
            }
            Ok(id)
        }
        fn limited(p: &Path, limit: u64) -> Result<Vec<u8>> {
            if fs::metadata(p).map_err(|_| "catalog file metadata")?.len() > limit {
                return Err("catalog file quota".into());
            }
            use std::io::Read;
            let mut raw=Vec::new();
            fs::File::open(p).map_err(|_|"catalog file open")?.take(limit+1).read_to_end(&mut raw).map_err(|_|"catalog file read")?;
            if raw.len() as u64>limit{return Err("catalog file quota".into());}
            Ok(raw)
        }
        let base = fs::canonicalize(base).map_err(|_| "catalog tenant base")?;
        let lab = inside(&base, &base.join("d0s-v4-lab"), true)?;
        absent(&lab.join("runtime.json"))?;
        absent(&lab.join("tables"))?;
        absent(&lab.join("catalog-transfer.json"))?;
        absent(&lab.join("transfer-plan.json"))?;
        let config = inside(&lab, &lab.join("catalog.json"), false)?;
        let config_bytes=limited(&config,32768)?;
        if binding.is_some_and(|b|b!=format!("flat-v1:{}",hash(&config_bytes))){
            return Err("loaded catalog config binding mismatch".into());
        }
        let mut c: Config = serde_json::from_slice(&config_bytes)
            .map_err(|_| "catalog config decode")?;
        if c.tenant != tenant || c.tables.is_empty() || c.tables.len() > 8 {
            return Err("catalog tenant or table count mismatch".into());
        }
        let raw = String::from_utf8(limited(&inside(&lab, &lab.join("app.un0"), false)?, 65536)?)
            .map_err(|_| "catalog source utf8")?;
        let program = un0_core::parse(&crate::project::source_body(&raw, false)?)?;
        let mut names = BTreeSet::new();
        for stmt in &program {
            match stmt {
                un0_core::Statement::Table(name, _, _) => {
                    if name == "sys"
                        || name.is_empty()
                        || name.len() > 32
                        || !name.as_bytes()[0].is_ascii_lowercase()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        || !names.insert(name.clone())
                    {
                        return Err("catalog table name invalid".into());
                    }
                }
                un0_core::Statement::Function(_) => {}
                _ => return Err("catalog mixed source declarations".into()),
            }
        }
        if names != c.tables.keys().cloned().collect() {
            return Err("catalog source table mismatch".into());
        }
        let aid = id(&c.authority_store)?;
        let mut ids = BTreeSet::from([aid]);
        let ak = Zeroizing::new(crate::registry::read_key(&inside(
            &lab,
            &lab.join("authority.key"),
            false,
        )?)?);
        let mut key_hashes = BTreeSet::from([hash(&*ak)]);
        c.witness.signer_key = inside(&lab, &c.witness.signer_key, false)?;
        c.witness.token_file = inside(&lab, &c.witness.token_file, false)?;
        if let Some(p) = &c.witness.tls_ca_file {
            c.witness.tls_ca_file = Some(inside(&lab, p, false)?);
        }
        let authority = WitnessedPages::open(
            BTreeStore::open(&inside(&lab, &lab.join("authority"), true)?, aid, &*ak)?,
            c.witness,
        )?;
        let mut tables = BTreeMap::new();
        for (name, cfg) in c.tables {
            let sid = id(&cfg.store)?;
            if !ids.insert(sid) {
                return Err("catalog duplicate store identity".into());
            }
            let table = inside(&lab, &lab.join(format!("table-{name}")), true)?;
            let key = Zeroizing::new(crate::registry::read_key(&inside(
                &table,
                &table.join("data.key"),
                false,
            )?)?);
            if !key_hashes.insert(hash(&*key)) {
                return Err("catalog master keys must be distinct".into());
            }
            let indexes = cfg.indexes.iter().map(String::as_str).collect::<Vec<_>>();
            let adapter = Adapter::parse_selected(&raw, &indexes, Some(&name))?;
            let store = BTreeStore::open(&inside(&table, &table.join("data"), true)?, sid, &*key)?;
            tables.insert(name, (store, adapter));
        }
        let runtime = Self { authority, tables };
        if initialize {
            let ct = runtime.controller();
            // An enrolled authority must never be reset by initialization.
            if ct.authority.witness.head()?.is_some() {
                return Err("catalog authority already enrolled; use recovery".into());
            }
            for store in std::iter::once(&runtime.authority.store)
                .chain(runtime.tables.values().map(|(s, _)| s))
            {
                if fs::read_dir(&store.objects.root)
                    .map_err(|_| "catalog directory list")?
                    .next()
                    .is_some()
                {
                    return Err("catalog initialization requires empty stores".into());
                }
            }
            let mut catalog = BTreeMap::new();
            for (name, (s, a)) in &runtime.tables {
                let p = s.genesis()?;
                let t = Indexed { store: s };
                let schema = a.evolution_schema();
                let mut mutations = t.init_plan(&p, &schema)?;
                mutations.push(a.migration_metadata(name, &schema, 1)?);
                let p = s.stage(&p, mutations)?;
                catalog.insert(
                    name.clone(),
                    Entry {
                        store: hex::encode(s.objects.store),
                        root: state(&p),
                    },
                );
            }
            ct.verify_catalog(&catalog)?;
            ct.authority.enroll()?;
            ct.init_linked(catalog, BTreeMap::new())?;
        }
        runtime.check_source(&raw, &names)?;
        Ok((raw, runtime))
    }

    pub(crate) fn layout_present(base: &Path) -> Result<bool> {
        let lab = base.join("d0s-v4-lab");
        for name in [
            "catalog.json",
            "catalog-transfer.json",
            "transfer-plan.json",
            "authority",
            "authority.key",
        ] {
            match fs::symlink_metadata(lab.join(name)) {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot determine catalog backend".into()),
            }
        }
        Ok(false)
    }

    // Build a runtime only from verified retired stores. Startup never
    // commits a pending migration; explicit migration mode may resume it.
    pub(super) fn from_transferred(
        authority: WitnessedPages<BTreeStore>,
        items: Vec<(BTreeStore, Adapter, MigrationLink)>,
        migrate: bool,
    ) -> Result<Self> {
        let mut tables = BTreeMap::new();
        let mut catalog = BTreeMap::new();
        let mut links = BTreeMap::new();
        for (store, adapter, link) in items {
            let name = adapter.table_name().to_owned();
            if tables.insert(name.clone(), (store, adapter)).is_some() {
                return Err("duplicate transfer table".into());
            }
            catalog.insert(
                name.clone(),
                Entry {
                    store: link.target_store.clone(),
                    root: link.active.clone(),
                },
            );
            links.insert(name, link);
        }
        let runtime = Self { authority, tables };
        let ct = runtime.controller();
        if migrate {
            ct.init_linked(catalog, links)?;
        } else {
            let (p, _) = ct.current()?;
            let e: Event = decode(
                &ct.authority
                    .store
                    .get(&p, &event_key(1))?
                    .ok_or("missing transfer bootstrap")?,
            )?;
            if e.after != catalog || e.migration != links {
                return Err("transfer bootstrap binding mismatch".into());
            }
            if ct.authority.current()? != p {
                return Err("transfer catalog changed".into());
            }
        }
        Ok(runtime)
    }
    #[cfg(test)]
    pub(super) fn bootstrap_transferred(
        authority: WitnessedPages<BTreeStore>,
        items: Vec<(BTreeStore, Adapter, MigrationLink)>,
    ) -> Result<Self> {
        let mut tables = BTreeMap::new();
        let mut catalog = BTreeMap::new();
        let mut links = BTreeMap::new();
        for (store, adapter, link) in items {
            let name = adapter.table_name().to_owned();
            if tables.insert(name.clone(), (store, adapter)).is_some() {
                return Err("duplicate transfer table".into());
            }
            catalog.insert(
                name.clone(),
                Entry {
                    store: link.target_store.clone(),
                    root: link.active.clone(),
                },
            );
            links.insert(name, link);
        }
        let runtime = Self { authority, tables };
        let ct = runtime.controller();
        // Simulate losing the reply after the destination prepare, then retry
        // with exactly the same transferred roots and historical links.
        let p = ct.authority.current()?;
        let event = Event {
            generation: 1,
            previous: p.digest.clone(),
            actor: "bootstrap".into(),
            role: "owner".into(),
            records: BTreeMap::new(),
            request: None,
            request_hash: None,
            before: BTreeMap::new(),
            after: catalog.clone(),
            migration: links.clone(),
            timestamp_unix: None,
        };
        let h = ct.authority.prepare(
            &p,
            vec![
                Mutation::Put(CATALOG.into(), encode(&catalog)?),
                Mutation::Put(event_key(1), encode(&event)?),
            ],
        )?;
        assert!(ct.current().is_err());
        let mut wrong = links.clone();
        wrong
            .values_mut()
            .next()
            .ok_or("fixture empty links")?
            .audit_count += 1;
        assert!(ct.init_linked(catalog.clone(), wrong).is_err());
        assert_eq!(ct.authority.witness.head()?.as_ref(), Some(&h));
        let p = ct.init_linked(catalog.clone(), links.clone())?;
        assert_eq!(ct.init_linked(catalog, links)?, p);
        println!("D0S_TRANSFER_DESTINATION_BOOTSTRAP_REPLAY_PASS");
        Ok(runtime)
    }
    fn controller(&self) -> Tenant<'_> {
        Tenant {
            authority: &self.authority,
            tables: self
                .tables
                .iter()
                .map(|(name, (store, adapter))| (name.clone(), Table { store, adapter }))
                .collect(),
        }
    }
    pub(crate) fn check_source(&self, source: &str, names: &BTreeSet<String>) -> Result<()> {
        if names != &self.tables.keys().cloned().collect()
            || self
                .tables
                .values()
                .any(|(_, a)| !a.runtime_source_matches(source))
        {
            return Err("tenant runtime source or catalog mismatch".into());
        }
        self.controller().current()?;
        Ok(())
    }
    pub(crate) fn join_target(&self, name: &str) -> Option<&str> {
        self.tables
            .get(name)?
            .1
            .join_view()
            .and_then(|(_, q)| q.join.as_ref().map(|j| j.table.as_str()))
    }
    pub(crate) fn read_view(
        &self,
        name: &str,
        role: &str,
        after: u32,
        query: &str,
    ) -> Result<(
        Vec<crate::app::PublicRow>,
        Option<u32>,
        Option<(String, un0_core::RecordSet)>,
    )> {
        let (_, rows, next, view) = self.controller().read_view(name, role, after, query)?;
        Ok((rows, next, view))
    }
    pub(crate) fn current_ticket(&self) -> Result<String> {
        // This is a signed concurrency fence only, not a verified data read.
        // read_view and submit still perform complete catalog/table verification.
        let p = self.authority.current()?;
        Ok(format!("{}:{}", p.generation, p.digest))
    }
    pub(crate) fn read(
        &self,
        name: &str,
        role: &str,
        after: u32,
        query: &str,
    ) -> Result<(Vec<crate::app::PublicRow>, Option<u32>)> {
        let (_, rows, next) = self.controller().read_table(name, role, after, query)?;
        Ok((rows, next))
    }
    pub(crate) fn change(
        &self,
        name: &str,
        actor: &str,
        role: &str,
        operation: &str,
        id: u32,
        revision: u32,
        values: Vec<un0_core::Value>,
        ticket: &str,
    ) -> Result<u32> {
        let parts: Vec<_> = ticket.split(':').collect();
        if parts.len() != 3 || !valid_hash(parts[1]) || !valid_hash(parts[2]) {
            return Err("invalid tenant ticket".into());
        }
        let generation = parts[0]
            .parse::<u64>()
            .map_err(|_| "invalid tenant ticket generation")?;
        if generation.to_string() != parts[0] || generation == 0 {
            return Err("invalid tenant ticket generation".into());
        }
        let p = Pin {
            generation,
            digest: parts[1].into(),
        };
        let op = match operation {
            "create" if id == 0 && revision == 0 => Op::Create(values),
            "update" if id > 0 && revision > 0 && revision < u32::MAX => {
                Op::Update(id.into(), revision.into(), values)
            }
            "delete" if id > 0 && revision > 0 && revision < u32::MAX => {
                Op::Delete(id.into(), revision.into())
            }
            _ => return Err("invalid tenant operation".into()),
        };
        let receipt =
            self.controller()
                .submit(&p, actor, role, parts[2], vec![(name.into(), op)])?;
        u32::try_from(
            *receipt
                .records
                .get(name)
                .ok_or("tenant receipt table missing")?,
        )
        .map_err(|_| "tenant record id".into())
    }
}
