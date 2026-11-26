//! Isolated cutover controller. Single signed coordinator is routing authority.
use super::super::page_migration::{HistoryLink, VerifiedHistory};
use super::*;
use crate::witness::State;
const ROUTE: &str = "cutover/state/v1";
// One route key plus every retained audit event; use the store's actual key budget.
const AUDIT_CAPACITY: u64 = (MAX_ROWS - 1) as u64;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Frozen,
    Trial,
    Live,
    RolledBack,
    Transferred,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    source_store: String,
    target_store: String,
    fence: Head,
    prior_head: Head,
    receipt: String,
    legacy_history: Option<HistoryLink>,
    initial: State,
    active: State,
    phase: Phase,
    seq: u64,
    audit_hash: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    destination: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    seq: u64,
    previous: String,
    anchor: String,
    fence_head: String,
    prior_head: String,
    phase: Phase,
    active: State,
    actor: String,
    action: String,
    record: Option<u64>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    destination: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreezeIntent {
    coordinator_store: String,
    source_store: String,
    target_store: String,
    prior_head: Head,
    receipt: String,
    legacy_history: Option<HistoryLink>,
    initial: State,
    actor: String,
}
struct Controller<'a> {
    source: &'a WitnessedPages<BTreeStore>,
    target: &'a BTreeStore,
    coordinator: &'a WitnessedPages<BTreeStore>,
    adapter: &'a Adapter,
}
fn pin(s: &State) -> Result<Pin> {
    WitnessedPages::<BTreeStore>::pin(s)
}
fn state(p: &Pin) -> State {
    WitnessedPages::<BTreeStore>::state(p)
}
fn anchor(receipt: &str, history: Option<&HistoryLink>) -> Result<String> {
    if let Some(h) = history {
        Ok(hash(encode(&(receipt, h))?.as_bytes()))
    } else {
        Ok(hash(receipt.as_bytes()))
    }
}
fn audit_key(n: u64) -> String {
    format!("cutover/audit/{n:016x}")
}
impl<'a> Controller<'a> {
    fn binding(&self, r: &Route) -> Result<()> {
        if r.source_store != hex::encode(self.source.store.objects.store)
            || r.target_store != hex::encode(self.target.objects.store)
            || r.source_store == r.target_store
            || self.coordinator.store.objects.store == self.source.store.objects.store
            || self.coordinator.store.objects.store == self.target.objects.store
        {
            return Err("cutover store binding".into());
        }
        Ok(())
    }
    fn fence(&self, r: &Route) -> Result<()> {
        self.binding(r)?;
        let pending = r.fence.pending.as_ref().ok_or("cutover fence missing")?;
        if r.prior_head.pending.is_some()
            || r.prior_head.state != pending.before
            || r.prior_head.index.checked_add(1) != Some(r.fence.index)
        {
            return Err("cutover prior head mismatch".into());
        }
        if r.fence.state != pending.before || self.source.witness.head()?.as_ref() != Some(&r.fence)
        {
            return Err("cutover fence changed".into());
        }
        let candidate = pin(&pending.after)?;
        let raw = self
            .source
            .store
            .get(&candidate, "cutover/fence/v1")?
            .ok_or("missing cutover intent")?;
        let intent: FreezeIntent = decode(&raw)?;
        if intent.coordinator_store != hex::encode(self.coordinator.store.objects.store)
            || intent.source_store != r.source_store
            || intent.target_store != r.target_store
            || intent.prior_head != r.prior_head
            || intent.receipt != r.receipt
            || intent.legacy_history != r.legacy_history
            || intent.initial != r.initial
        {
            return Err("cutover fence marker mismatch".into());
        }
        self.source.store.verify_all(&pin(&pending.before)?)?;
        Ok(())
    }
    fn load_at(&self, p: &Pin) -> Result<Route> {
        let raw = self
            .coordinator
            .store
            .get(p, ROUTE)?
            .ok_or("missing cutover route")?;
        let r: Route = decode(&raw)?;
        self.binding(&r)?;
        if r.seq == 0
            || r.seq > AUDIT_CAPACITY
            || self.coordinator.store.verify_all(p)? != r.seq as usize + 1
        {
            return Err("cutover audit cardinality".into());
        }
        if (r.phase==Phase::Transferred)!=r.destination.is_some()||r.destination.as_ref().is_some_and(|d|d.len()!=32||hex::decode(d).map(|b|hex::encode(b)!=*d).unwrap_or(true)){return Err("cutover destination invalid".into());}
        let anchor = anchor(&r.receipt, r.legacy_history.as_ref())?;
        let mut prev = anchor.clone();
        let mut phase: Option<Phase> = None;
        let mut active = r.initial.clone();
        let mut i = 0u64;
        self.coordinator.store.scan_each(p, |key, raw| {
            if key == ROUTE {
                return Ok(());
            }
            i = i.checked_add(1).ok_or("audit sequence overflow")?;
            if key != audit_key(i) || i > r.seq {
                return Err("cutover audit key mismatch".into());
            }
            let e: Audit = decode(raw)?;
            if e.seq != i
                || e.previous != prev
                || e.anchor != anchor
                || e.fence_head != r.fence.head
                || e.prior_head != r.prior_head.head
                || e.actor.is_empty()
                || e.actor.len() > 128
                || e.destination.as_ref()!=if e.phase==Phase::Transferred{r.destination.as_ref()}else{None}
            {
                return Err("cutover audit chain".into());
            }
            match (&phase, &e.phase, e.action.as_str(), e.record) {
                (None, Phase::Frozen, "freeze", None)
                | (Some(Phase::Frozen), Phase::Trial, "trial", None)
                | (Some(Phase::Trial), Phase::Live, "activate", None)
                | (Some(Phase::Live), Phase::Transferred, "transfer", None)
                | (Some(Phase::Frozen | Phase::Trial), Phase::RolledBack, "rollback", None)
                    if e.active == active => {}
                (Some(Phase::Live), Phase::Live, "create" | "update" | "delete", Some(id))
                    if id > 0 =>
                {
                    let old = pin(&active)?;
                    let new = pin(&e.active)?;
                    if old.generation.checked_add(1) != Some(new.generation)
                        || self.target.previous(&new)?.as_deref() != Some(old.digest.as_str())
                    {
                        return Err("cutover audit lineage".into());
                    }
                }
                _ => return Err("cutover invalid audit transition".into()),
            }
            phase = Some(e.phase.clone());
            active = e.active.clone();
            if i == r.seq && (e.phase != r.phase || e.active != r.active) {
                return Err("cutover audit head".into());
            }
            prev = hash(raw.as_bytes());
            Ok(())
        })?;
        if i != r.seq || prev != r.audit_hash {
            return Err("cutover audit digest".into());
        }
        Ok(r)
    }
    fn current(&self) -> Result<(Pin, Route)> {
        let p = self.coordinator.current()?;
        let r = self.load_at(&p)?;
        Ok((p, r))
    }
    fn append_plan(
        &self,
        mut r: Route,
        actor: &str,
        action: &str,
        record: Option<u64>,
    ) -> Result<Vec<Mutation>> {
        if actor.is_empty() || actor.len() > 128 || r.seq >= AUDIT_CAPACITY {
            return Err("cutover audit quota".into());
        }
        r.seq += 1;
        let e = Audit {
            seq: r.seq,
            previous: r.audit_hash.clone(),
            anchor: anchor(&r.receipt, r.legacy_history.as_ref())?,
            fence_head: r.fence.head.clone(),
            prior_head: r.prior_head.head.clone(),
            phase: r.phase.clone(),
            active: r.active.clone(),
            actor: actor.into(),
            action: action.into(),
            record,
            destination:r.destination.clone(),
        };
        let raw = encode(&e)?;
        r.audit_hash = hash(raw.as_bytes());
        Ok(vec![
            Mutation::Put(ROUTE.into(), encode(&r)?),
            Mutation::Put(audit_key(r.seq), raw),
        ])
    }
    fn append(
        &self,
        p: &Pin,
        r: Route,
        actor: &str,
        action: &str,
        record: Option<u64>,
    ) -> Result<Pin> {
        let pending = self
            .coordinator
            .prepare(p, self.append_plan(r, actor, action, record)?)?;
        self.resolve_pending(&pending)
    }

    fn resolve_pending(&self, expected: &Head) -> Result<Pin> {
        let head = self
            .coordinator
            .witness
            .head()?
            .ok_or("missing cutover coordinator")?;
        if &head != expected {
            return Err("stale cutover pending".into());
        }
        let pending = head.pending.as_ref().ok_or("missing cutover pending")?;
        let before = pin(&pending.before)?;
        let after = pin(&pending.after)?;
        let r = self.load_at(&after)?;
        self.fence(&r)?;
        if before.generation == 0 {
            if self.coordinator.store.verify_all(&before)? != 0
                || r.seq != 1
                || r.phase != Phase::Frozen
            {
                return Err("cutover first event mismatch".into());
            }
        } else {
            let old = self.load_at(&before)?;
            if old.source_store != r.source_store
                || old.target_store != r.target_store
                || old.fence != r.fence
                || old.prior_head != r.prior_head
                || old.receipt != r.receipt
                || old.legacy_history != r.legacy_history
                || old.initial != r.initial
                || old.seq.checked_add(1) != Some(r.seq)
                || (old.destination!=r.destination && !(old.phase==Phase::Live&&r.phase==Phase::Transferred&&old.destination.is_none()&&r.destination.is_some()))
            {
                return Err("cutover pending immutable binding".into());
            }
            let e: Audit = decode(
                &self
                    .coordinator
                    .store
                    .get(&after, &audit_key(r.seq))?
                    .ok_or("missing pending audit")?,
            )?;
            if e.previous != old.audit_hash {
                return Err("cutover pending audit predecessor".into());
            }
        }
        if r.phase != Phase::RolledBack {
            self.verify_target(&r)?;
        }
        let p = self.coordinator.resolve(&head, true)?;
        self.fence(&r)?;
        Ok(p)
    }

    fn verify_target(&self, r: &Route) -> Result<Pin> {
        let p = pin(&r.active)?;
        self.target.verify_all(&p)?;
        let t = Indexed { store: self.target };
        let (_, next) = self.adapter.evolution_binding(&t, &p)?;
        self.adapter.migration_audit(&t, &p, next)?;
        Ok(p)
    }

    fn freeze(
        &self,
        plan: &Evolution,
        before: &Pin,
        old: &Adapter,
        after: &Pin,
        actor: &str,
        history: Option<&VerifiedHistory>,
    ) -> Result<Head> {
        if actor.is_empty() || actor.len() > 128 {
            return Err("cutover actor invalid".into());
        }
        let c = self.coordinator.current()?;
        if c.generation != 0 || self.coordinator.store.verify_all(&c)? != 0 {
            return Err("cutover coordinator occupied".into());
        }
        let receipt = plan.confirm(
            self.source,
            before,
            old,
            self.target,
            after,
            self.adapter,
            self.coordinator,
        )?;
        let legacy_history = history
            .map(|h| h.bind(&self.source.store, before))
            .transpose()?;
        let prior_head = self
            .source
            .witness
            .head()?
            .ok_or("missing source history head")?;
        if prior_head.pending.is_some() || prior_head.state != state(before) {
            return Err("source history changed".into());
        }
        let intent = FreezeIntent {
            coordinator_store: hex::encode(self.coordinator.store.objects.store),
            source_store: hex::encode(self.source.store.objects.store),
            target_store: hex::encode(self.target.objects.store),
            prior_head,
            receipt,
            legacy_history,
            initial: state(after),
            actor: actor.into(),
        };
        self.source.prepare(
            before,
            vec![Mutation::Put("cutover/fence/v1".into(), encode(&intent)?)],
        )
    }
    // Reconstruct the exact cutover from signed pending source and its marker.
    // Never clear an unknown pending operation. No external checkpoint required.
    fn recover_begin(&self, plan: &Evolution, old: &Adapter) -> Result<Pin> {
        let fence = self.source.witness.head()?.ok_or("missing source fence")?;
        let pending = fence.pending.as_ref().ok_or("no source fence")?;
        let before = pin(&pending.before)?;
        let candidate = pin(&pending.after)?;
        self.source.store.verify_all(&candidate)?;
        let raw = self
            .source
            .store
            .get(&candidate, "cutover/fence/v1")?
            .ok_or("missing freeze intent")?;
        let i: FreezeIntent = decode(&raw)?;
        if i.coordinator_store != hex::encode(self.coordinator.store.objects.store)
            || i.actor.is_empty()
            || i.actor.len() > 128
        {
            return Err("freeze intent binding".into());
        }
        let after = pin(&i.initial)?;
        if plan.receipt(&self.source.store, &before, self.target, &after)? != i.receipt {
            return Err("freeze intent receipt mismatch".into());
        }
        let anchor = anchor(&i.receipt, i.legacy_history.as_ref())?;
        let r = Route {
            source_store: i.source_store,
            target_store: i.target_store,
            fence,
            prior_head: i.prior_head,
            receipt: i.receipt,
            legacy_history: i.legacy_history,
            initial: i.initial.clone(),
            active: i.initial,
            phase: Phase::Frozen,
            seq: 0,
            destination:None,
            audit_hash: anchor,
        };
        self.fence(&r)?;
        plan.verify_adapter_candidate(
            &self.source.store,
            &before,
            old,
            self.target,
            &after,
            self.adapter,
        )?;
        let h = self
            .coordinator
            .witness
            .head()?
            .ok_or("missing cutover coordinator")?;
        if h.pending.is_some() {
            let p = pin(&h.pending.as_ref().unwrap().after)?;
            let found = self.load_at(&p)?;
            if found.seq != 1
                || found.fence != r.fence
                || found.receipt != r.receipt
                || found.legacy_history != r.legacy_history
                || found.initial != r.initial
            {
                return Err("freeze recovery pending mismatch".into());
            }
            return self.resolve_pending(&h);
        }
        let c = pin(&h.state)?;
        if c.generation == 0 && self.coordinator.store.verify_all(&c)? == 0 {
            return self.append(&c, r, &i.actor, "freeze", None);
        }
        let found = self.load_at(&c)?;
        if found.seq == 1
            && found.phase == Phase::Frozen
            && found.fence == r.fence
            && found.receipt == r.receipt
            && found.legacy_history == r.legacy_history
            && found.initial == r.initial
        {
            return Ok(c);
        }
        Err("freeze recovery coordinator occupied".into())
    }
    fn begin(
        &self,
        plan: &Evolution,
        before: &Pin,
        old: &Adapter,
        after: &Pin,
        actor: &str,
        history: Option<&VerifiedHistory>,
    ) -> Result<Pin> {
        self.freeze(plan, before, old, after, actor, history)?;
        self.recover_begin(plan, old)
    }
    fn transition(&self, expected: &Pin, next: Phase, actor: &str) -> Result<Pin> {
        let (p, mut r) = self.current()?;
        if &p != expected {
            return Err("stale cutover route".into());
        }
        self.fence(&r)?;
        let action = match (&r.phase, &next) {
            (Phase::Frozen, Phase::Trial) => "trial",
            (Phase::Trial, Phase::Live) => "activate",
            (Phase::Frozen | Phase::Trial, Phase::RolledBack) => "rollback",
            _ => return Err("cutover transition denied".into()),
        };
        if next != Phase::RolledBack {
            self.verify_target(&r)?;
        }
        r.phase = next;
        self.append(&p, r, actor, action, None)
    }

    // A transfer is terminal on the old signed coordinator.
    fn transfer(&self,destination:[u8;16],actor:&str)->Result<(Pin,Route)>{self.transfer_expected(destination,actor,None)}
    fn transfer_expected(&self,destination:[u8;16],actor:&str,expected:Option<&State>)->Result<(Pin,Route)>{
        if [self.source.store.objects.store,self.target.objects.store,self.coordinator.store.objects.store].contains(&destination){return Err("cutover destination identity collision".into());}
        let dest=hex::encode(destination);
        let head=self.coordinator.witness.head()?.ok_or("missing cutover coordinator")?;
        if let Some(pending)=&head.pending{
            if expected.is_some_and(|s|s!=&pending.before){return Err("transfer pending predecessor changed".into());}
            let candidate=self.load_at(&pin(&pending.after)?)?;
            if candidate.phase!=Phase::Transferred||candidate.destination.as_deref()!=Some(dest.as_str()){return Err("different cutover pending".into());}
            self.resolve_pending(&head)?;
        }
        let(p,mut r)=self.current()?;
        self.fence(&r)?;
        self.verify_target(&r)?;
        if r.phase==Phase::Transferred{
            if r.destination.as_deref()!=Some(dest.as_str()){return Err("cutover already transferred elsewhere".into());}
            if let Some(s)=expected{let prior=pin(s)?;if prior.generation.checked_add(1)!=Some(p.generation)||self.coordinator.store.previous(&p)?.as_deref()!=Some(prior.digest.as_str()){return Err("transferred predecessor changed".into());}}
            self.coordinator.witness.verify(&state(&p))?;
            return Ok((p,r));
        }
        if r.phase!=Phase::Live||expected.is_some_and(|s|s!=&state(&p)){return Err("cutover not live or stale".into());}
        r.phase=Phase::Transferred;
        r.destination=Some(dest);
        let committed=self.append(&p,r,actor,"transfer",None)?;
        let(p,r)=self.current()?;
        if p!=committed{return Err("cutover transfer changed".into());}
        self.fence(&r)?;
        self.coordinator.witness.verify(&state(&p))?;
        Ok((p,r))
    }
    fn release_rollback(&self) -> Result<Pin> {
        let (p, r) = self.current()?;
        if r.phase != Phase::RolledBack {
            return Err("cutover rollback not authorized".into());
        }
        self.coordinator.witness.verify(&state(&p))?;
        let before = pin(&r
            .fence
            .pending
            .as_ref()
            .ok_or("missing rollback fence")?
            .before)?;
        let head = self
            .source
            .witness
            .head()?
            .ok_or("missing rollback source")?;
        if head == r.fence {
            self.fence(&r)?;
            return self.source.resolve(&r.fence, false);
        }
        if head.pending.is_none() && head.state == state(&before) {
            self.source.store.verify_all(&before)?;
            return Ok(before);
        }
        Err("rollback source no longer matches".into())
    }
    fn read(&self, key: &str) -> Result<Option<String>> {
        let (p, r) = self.current()?;
        if !matches!(r.phase, Phase::Trial | Phase::Live) {
            return Err("cutover read unavailable".into());
        }
        self.fence(&r)?;
        let active = self.verify_target(&r)?;
        let v = self.target.get(&active, key)?;
        self.coordinator.witness.verify(&state(&p))?;
        Ok(v)
    }
    fn write(
        &self,
        expected: &Pin,
        actor: &str,
        role: &str,
        op: super::un0_adapter::Op,
    ) -> Result<(u64, Pin)> {
        let (p, mut r) = self.current()?;
        if &p != expected || r.phase != Phase::Live {
            return Err("cutover write unavailable".into());
        }
        self.fence(&r)?;
        let before = self.verify_target(&r)?;
        let t = Indexed { store: self.target };
        let action = match &op {
            super::un0_adapter::Op::Create(_) => "create",
            super::un0_adapter::Op::Update(..) => "update",
            super::un0_adapter::Op::Delete(..) => "delete",
        };
        let (id, changes) = self.adapter.plan(&t, &before, actor, role, op)?;
        let after = self.target.stage(&before, changes)?;
        r.active = state(&after);
        self.verify_target(&r)?;
        self.fence(&r)?;
        Ok((id, self.append(&p, r, actor, action, Some(id))?))
    }
}

#[cfg(test)]
pub(super) fn probe(
    root: &Path,
    source: &WitnessedPages<BTreeStore>,
    plan: &Evolution,
    old: &Adapter,
    new: &Adapter,
    rollback_binding: Binding,
    live_binding: Binding,
    source_binding: Binding,
    runtime_source: &str,
) -> Result<()> {
    use super::super::un0_adapter::Op;
    use un0_core::Value;

    // Seed >32 valid synthetic business rows before signed cutover.
    let mut before = source.current()?;
    let table = Indexed {
        store: &source.store,
    };
    let schema = old.evolution_schema();
    let (_, mut next) = old.evolution_binding(&table, &before)?;
    for _ in 0..4 {
        let changes = (next..next + 10)
            .map(|id| {
                Change::Create(
                    id,
                    vec![
                        Scalar::Text(format!("Seed{id}")),
                        Scalar::Int(2),
                        Scalar::Int(300),
                        Scalar::Int(600),
                        Scalar::Bool(false),
                    ],
                )
            })
            .collect();
        let mut mutations = table.plan(&before, changes)?;
        next += 10;
        mutations.push(old.migration_metadata("inventory", &schema, next)?);
        before = source.transact(&before, mutations)?;
    }
    assert!(old.migration_audit(&table, &before, next)?.0 > 32);
    for (name, id, key, binding, live) in [
        ("rollback", [56; 16], [150; 32], rollback_binding, false),
        ("live", [57; 16], [151; 32], live_binding, true),
    ] {
        let tp = root.join(format!("cutover-{name}-target"));
        let cp = root.join(format!("cutover-{name}-coordinator"));
        fs::create_dir(&tp).map_err(|_| "cutover target directory")?;
        fs::create_dir(&cp).map_err(|_| "cutover coordinator directory")?;
        let target = BTreeStore::open(&tp, if live { [152; 16] } else { [153; 16] }, &[154; 32])?;
        let open = || WitnessedPages::open(BTreeStore::open(&cp, id, &key)?, binding.clone());
        let c = open()?;
        c.enroll()?;
        let after = plan.adapter_candidate(&source.store, &before, old, &target, new)?;
        let ct = Controller {
            source,
            target: &target,
            coordinator: &c,
            adapter: new,
        };
        let frozen = if !live {
            let fence = ct.freeze(plan, &before, old, &after, "operator", None)?;
            assert!(source.current().is_err());
            assert_eq!(c.current()?.generation, 0);
            drop(ct);
            drop(c);
            let c = open()?;
            let ct = Controller {
                source,
                target: &target,
                coordinator: &c,
                adapter: new,
            };
            let frozen = ct.recover_begin(plan, old)?;
            assert_eq!(ct.recover_begin(plan, old)?, frozen);
            assert_eq!(source.witness.head()?.as_ref(), Some(&fence));
            frozen
        } else {
            ct.begin(plan, &before, old, &after, "operator", None)?
        };
        let c = open()?;
        let ct = Controller {
            source,
            target: &target,
            coordinator: &c,
            adapter: new,
        };
        assert!(source.current().is_err());
        assert!(
            source
                .transact(
                    &before,
                    vec![Mutation::Put("unexpected".into(), "x".into())]
                )
                .is_err()
        );
        assert!(ct.read("schema/v1").is_err());
        assert!(ct.release_rollback().is_err());
        let trial = ct.transition(&frozen, Phase::Trial, "operator")?;
        assert!(ct.transition(&frozen, Phase::Live, "operator").is_err());
        assert!(ct.read("schema/v1")?.is_some());
        let values = || {
            vec![
                Value::Text("New".into()),
                Value::Int(2),
                Value::Int(300),
                Value::Int(0),
                Value::Bool(false),
                Value::Bool(true),
            ]
        };
        assert!(
            ct.write(&trial, "alice", "editor", Op::Create(values()))
                .is_err()
        );
        if !live {
            // Damage candidate after trial, then crash after durable rollback PREPARE.
            let file = target.objects.object(&after.digest)?;
            let original = fs::read(&file).map_err(|_| "candidate read")?;
            fs::remove_file(&file).map_err(|_| "candidate removal")?;
            let (_, mut r) = ct.current()?;
            r.phase = Phase::RolledBack;
            let pending = c.prepare(&trial, ct.append_plan(r, "operator", "rollback", None)?)?;
            assert!(ct.current().is_err());
            drop(ct);
            drop(c);
            let c = open()?;
            let ct = Controller {
                source,
                target: &target,
                coordinator: &c,
                adapter: new,
            };
            let rollback = ct.resolve_pending(&pending)?;
            fs::write(&file, original).map_err(|_| "candidate restore")?;
            assert!(ct.read("schema/v1").is_err());
            // Crash/restart before releasing the source fence.
            drop(ct);
            drop(c);
            let c = open()?;
            let ct = Controller {
                source,
                target: &target,
                coordinator: &c,
                adapter: new,
            };
            assert_eq!(ct.current()?.0, rollback);
            assert_eq!(ct.release_rollback()?, before);
            assert_eq!(ct.release_rollback()?, before);
            assert_eq!(ct.current()?.1.seq, 3);
        } else {
            let active = ct.transition(&trial, Phase::Live, "operator")?;
            assert!(
                ct.transition(&active, Phase::RolledBack, "operator")
                    .is_err()
            );
            assert!(
                ct.write(&active, "alice", "viewer", Op::Create(values()))
                    .is_err()
            );
            let (id, next) = ct.write(&active, "alice", "editor", Op::Create(values()))?;
            assert!(
                ct.write(&active, "alice", "editor", Op::Create(values()))
                    .is_err()
            );
            let raw = ct.read(&row_key(id))?.ok_or("cutover row missing")?;
            let r: Row = decode(&raw)?;
            assert_eq!(r.values[3], Scalar::Int(600));
            assert_eq!(ct.current()?.0, next);
            assert_eq!(ct.current()?.1.seq, 4);
            assert!(ct.release_rollback().is_err());
            assert!(source.current().is_err());
            // Offline staged continuation of the exact signed chain; no additional Witness
            // commitments or production writes. Exercise >64 events and full verification.
            let (mut cp, mut route) = ct.current()?;
            for rev in 1..=65u64 {
                let active = pin(&route.active)?;
                let t = Indexed { store: &target };
                let (_, changes) = new.plan(
                    &t,
                    &active,
                    "alice",
                    "editor",
                    Op::Update(id, rev, values()),
                )?;
                let next = target.stage(&active, changes)?;
                route.active = state(&next);
                let mutations = ct.append_plan(route, "alice", "update", Some(id))?;
                cp = c.store.stage(&cp, mutations)?;
                route = ct.load_at(&cp)?;
            }
            assert_eq!(route.seq, 69);
            assert_eq!(ct.current()?.1.seq, 4);
            println!("D0S_CUTOVER_AUDIT_69_EVENTS_PASS");

            #[cfg(all(test, feature = "d0s-v4-lab"))]
            {
                let (loaded_source, loaded, unused_db, _) = runtime_fixture_lab(
                    root,
                    &tp,
                    &root.join("cutover-live-coordinator"),
                    source.store.objects.store,
                    &source_binding,
                    &binding,
                    runtime_source,
                )?;
                assert_eq!(loaded_source, runtime_source);
                assert!(unused_db.snapshot()?.is_empty());
                assert!(loaded.rows("viewer")?.iter().any(|r| r.id as u64 == id));
                drop(loaded);
                println!("D0S_RUNTIME_TENANT_CONFIG_BOUND_PASS");
                let backend = RuntimeBackend {
                    source: WitnessedPages::open(
                        BTreeStore::open(root, source.store.objects.store, &[66; 32])?,
                        source_binding.clone(),
                    )?,
                    target: BTreeStore::open(&tp, [152; 16], &[154; 32])?,
                    coordinator: open()?,
                    adapter: Adapter::parse(runtime_source, &["stock", "amount", "by_name_stock=name+stock"])?,
                };
                assert!(backend.check_source("wrong source").is_err());
                let legacy_path = root.join("runtime-unused-legacy.d0s");
                crate::dos::Database::init(&legacy_path, &[160; 32])?;
                let legacy_bytes = fs::read(&legacy_path).map_err(|_| "runtime legacy read")?;
                let apps = crate::app::Applications::new_v4(
                    runtime_source.into(),
                    crate::dos::Database::from_secret(legacy_path.clone(), &[160; 32])?,
                    backend,
                )?;
                assert!(apps.initialize().is_err());
                let app = apps.route("/inventory").ok_or("runtime route absent")?;
                let (rows, _) = apps.read_view(app, "alice", "viewer", "")?;
                assert!(rows.iter().any(|r| r.id as u64 == id));
                assert!(rows.len() > 32);
                assert!(apps.read_view(app, "alice", "unknown", "").is_err());
                assert!(
                    app.change(&apps, "alice", "viewer", "create", 0, 0, values())
                        .is_err()
                );
                let mut bad = values();
                bad[1] = Value::Int(-1);
                assert!(
                    app.change(&apps, "alice", "editor", "create", 0, 0, bad)
                        .is_err()
                );
                let created = app.change(&apps, "alice", "editor", "create", 0, 0, values())?;
                let mut edited = values();
                edited[1] = Value::Int(5);
                assert_eq!(
                    app.change(
                        &apps,
                        "alice",
                        "editor",
                        "update",
                        created,
                        1,
                        edited.clone()
                    )?,
                    created
                );
                assert!(
                    app.change(&apps, "alice", "editor", "update", created, 1, edited)
                        .is_err()
                );
                let (rows, _) = apps.read_view(app, "alice", "viewer", "")?;
                let row = rows
                    .iter()
                    .find(|r| r.id == created)
                    .ok_or("runtime row missing")?;
                assert_eq!(row.revision, 2);
                assert_eq!(row.values[3], Value::Int(1500));
                assert!(
                    app.change(&apps, "alice", "editor", "delete", created, 2, values())
                        .is_err()
                );
                assert_eq!(
                    app.change(&apps, "alice", "owner", "delete", created, 2, values())?,
                    created
                );
                let (rows, _) = apps.read_view(app, "alice", "viewer", "")?;
                assert!(!rows.iter().any(|r| r.id == created));
                assert_eq!(
                    fs::read(&legacy_path).map_err(|_| "runtime legacy read")?,
                    legacy_bytes
                );
                assert_eq!(ct.current()?.1.seq, 7);
                println!("D0S_RUNTIME_APPLICATION_GET_POST_NO_FALLBACK_PASS");
                let registry = crate::registry::Root::open(&root.join("runtime-root"))?;
                let account = registry.tenant("lab")?;
                // Exercise HTTP against the original fixture store, not the read-only
                // copy used for startup config validation.
                crate::http::lab_http_probe(&registry, "lab", &account.identity, &apps)?;
                assert_eq!(ct.current()?.1.seq, 10);
                assert_eq!(
                    fs::read(&legacy_path).map_err(|_| "runtime legacy read")?,
                    legacy_bytes
                );
                assert!(account.data.snapshot()?.is_empty());
            }

            // Trial fixture ends with old source fenced, as after production activation.
        }
    }
    println!("D0S_CUTOVER_FENCE_AUDIT_ROLLBACK_LIVE_PASS");
    Ok(())
}

#[cfg(test)]
pub(super) fn probe_history(
    root: &Path,
    source: &WitnessedPages<BTreeStore>,
    old: &Adapter,
    source_text: &str,
    history: &VerifiedHistory,
    binding: Binding,
) -> Result<()> {
    let changed = source_text
        .replace("quantity", "stock")
        .replace("\"stock:int\")", "\"stock:int\",\"enabled:bool\")");
    let new = Adapter::parse(&changed, &["stock", "enabled"])?;
    let plan = Evolution::new(
        old.evolution_schema(),
        new.evolution_schema(),
        vec![
            Column::Existing("quantity".into()),
            Column::Default(Scalar::Bool(true)),
        ],
    )?;
    let before = source.current()?;
    let tp = root.join("history-cutover-target");
    let cp = root.join("history-cutover-coordinator");
    fs::create_dir(&tp).map_err(|_| "history target dir")?;
    fs::create_dir(&cp).map_err(|_| "history coordinator dir")?;
    let target = BTreeStore::open(&tp, [155; 16], &[156; 32])?;
    let c = WitnessedPages::open(BTreeStore::open(&cp, [58; 16], &[157; 32])?, binding)?;
    c.enroll()?;
    let after = plan.adapter_candidate(&source.store, &before, old, &target, &new)?;
    let ct = Controller {
        source,
        target: &target,
        coordinator: &c,
        adapter: &new,
    };
    let frozen = ct.begin(&plan, &before, old, &after, "operator", Some(history))?;
    assert_eq!(
        ct.current()?.1.legacy_history,
        Some(history.bind(&source.store, &before)?)
    );
    let trial = ct.transition(&frozen, Phase::Trial, "operator")?;
    let rollback = ct.transition(&trial, Phase::RolledBack, "operator")?;
    assert_eq!(ct.current()?.0, rollback);
    assert_eq!(ct.release_rollback()?, before);
    assert_eq!(
        ct.current()?.1.legacy_history,
        Some(history.bind(&source.store, &before)?)
    );
    println!("D0S_CUTOVER_LEGACY_HISTORY_ANCHOR_PASS");
    Ok(())
}

#[cfg(feature = "d0s-v4-lab")]
pub(crate) struct RuntimeBackend {
    source: WitnessedPages<BTreeStore>,
    target: BTreeStore,
    coordinator: WitnessedPages<BTreeStore>,
    adapter: Adapter,
}
#[cfg(feature = "d0s-v4-lab")]
impl RuntimeBackend {
    pub(crate) fn table_name(&self)->&str{self.adapter.table_name()}
    pub(crate) fn store_ids(&self)->[[u8;16];3]{[self.source.store.objects.store,self.target.objects.store,self.coordinator.store.objects.store]}
    fn controller(&self) -> Controller<'_> {
        Controller {
            source: &self.source,
            target: &self.target,
            coordinator: &self.coordinator,
            adapter: &self.adapter,
        }
    }
    pub(crate) fn check_source(&self, raw: &str) -> Result<()> {
        if !self.adapter.runtime_source_matches(raw) {
            return Err("lab UN0 source mismatch".into());
        }
        let ct = self.controller();
        let (p, r) = ct.current()?;
        if !matches!(r.phase, Phase::Trial | Phase::Live) {
            return Err("lab route inactive".into());
        }
        ct.fence(&r)?;
        ct.verify_target(&r)?;
        ct.coordinator.witness.verify(&state(&p))?;
        Ok(())
    }
    pub(crate) fn rows(&self, role: &str) -> Result<Vec<crate::app::PublicRow>> {
        Ok(self.rows_page(role, 0, "")?.0)
    }
    pub(crate) fn rows_page(
        &self,
        role: &str,
        after: u32,
        query: &str,
    ) -> Result<(Vec<crate::app::PublicRow>, Option<u32>)> {
        let(rows,next,_)=self.read_page(role,after,query)?;
        Ok((rows,next))
    }
    pub(crate) fn read_page(&self,role:&str,after:u32,query:&str)->Result<(Vec<crate::app::PublicRow>,Option<u32>,Option<(String,un0_core::RecordSet)>)>{
        let ct = self.controller();
        let (p, r) = ct.current()?;
        if !matches!(r.phase, Phase::Trial | Phase::Live) {
            return Err("lab route inactive".into());
        }
        ct.fence(&r)?;
        let active = ct.verify_target(&r)?;
        let rows = self.adapter.runtime_rows(
            &Indexed {
                store: &self.target,
            },
            &active,
            role,
            after,
            query,
        )?;
        let view=self.adapter.runtime_view(&Indexed{store:&self.target},&active,role)?;
        ct.fence(&r)?;
        ct.coordinator.witness.verify(&state(&p))?;
        Ok((rows.0,rows.1,view))
    }

    pub(crate) fn join_target(&self)->Option<&str>{
        self.adapter.join_view().and_then(|(_,q)|q.join.as_ref().map(|j|j.table.as_str()))
    }
    pub(crate) fn read_join_page(&self,right:&Self,role:&str,after:u32,query:&str)->Result<(Vec<crate::app::PublicRow>,Option<u32>,Option<(String,un0_core::RecordSet)>)>{
        let(alias,plan)=self.adapter.join_view().ok_or("missing JOIN declaration")?;
        if self.join_target()!=Some(right.table_name())||self.table_name()==right.table_name()||
            self.store_ids().iter().any(|id|right.store_ids().contains(id)){
            return Err("JOIN backend identity mismatch".into());
        }
        let l=self.controller();let r=right.controller();
        let(lp,lr)=l.current()?;let(rp,rr)=r.current()?;
        if !matches!(lr.phase,Phase::Trial|Phase::Live)||!matches!(rr.phase,Phase::Trial|Phase::Live){
            return Err("JOIN route inactive".into());
        }
        l.fence(&lr)?;r.fence(&rr)?;
        let la=l.verify_target(&lr)?;let ra=r.verify_target(&rr)?;
        let lt=Indexed{store:&self.target};let rt=Indexed{store:&right.target};
        let (rows,next)=self.adapter.runtime_rows(&lt,&la,role,after,query)?;
        let left=self.adapter.runtime_snapshot(&lt,&la,role)?;
        let key=&plan.join.as_ref().ok_or("JOIN declaration missing")?.right_key;
        let joined=if right.adapter.supports_join_lookup(key){
            plan.execute_native_index_join(&left,&right.adapter.runtime_field_defs(),|value|right.adapter.runtime_join_lookup(&rt,&ra,role,key,value))?
        }else{
            let right_rows=right.adapter.runtime_snapshot(&rt,&ra,role)?;
            plan.execute_native_join(&left,&right_rows)?
        };
        // Recheck both monotonic signed roots in the same order. No silent
        // retry or cross-table write transaction is implied.
        l.fence(&lr)?;r.fence(&rr)?;
        if l.coordinator.current()?!=lp||r.coordinator.current()?!=rp{
            return Err("JOIN signed roots changed; retry request".into());
        }
        Ok((rows,next,Some((alias.into(),joined))))
    }
    pub(crate) fn change(
        &self,
        actor: &str,
        role: &str,
        op: &str,
        id: u32,
        revision: u32,
        values: Vec<un0_core::Value>,
    ) -> Result<u32> {
        use super::super::un0_adapter::Op;
        let ct = self.controller();
        let (p, r) = ct.current()?;
        if r.phase != Phase::Live {
            return Err("lab route read-only".into());
        }
        ct.fence(&r)?;
        let active = ct.verify_target(&r)?;
        let t = Indexed {
            store: &self.target,
        };
        let (_, next) = self.adapter.evolution_binding(&t, &active)?;
        let operation = match op {
            "create" if id == 0 && revision == 0 && next <= u32::MAX as u64 => Op::Create(values),
            "update" if id > 0 && revision > 0 && revision < u32::MAX => {
                Op::Update(id.into(), revision.into(), values)
            }
            "delete" if id > 0 && revision > 0 && revision < u32::MAX => {
                Op::Delete(id.into(), revision.into())
            }
            _ => return Err("lab operation or quota".into()),
        };
        // Preserve the legacy HTTP bounds and deny before publishing out-of-range rows.
        let (id, _) = ct.write(&p, actor, role, operation)?;
        u32::try_from(id).map_err(|_| "lab record id".into())
    }
}

#[cfg(feature = "d0s-v4-lab")]
impl RuntimeBackend {
    // Explicit operator-only, separate tenant lab directory. All paths are
    // fixed or constrained to that directory; never accept a request-supplied path.
    pub(crate) fn open_lab(base:&Path,tenant:&str)->Result<(String,Self)>{Self::open_lab_selected(base,tenant,None)}


    /// Operator-provisioned authority and retained old table layout. No moving
    /// or copying database files, no enrollment, and no automatic fallback.
    pub(crate) fn open_transferred_catalog(base:&Path,tenant:&str,migrate:bool)->Result<(String,super::super::page_tenant_tx::TenantRuntime)>{
        Self::open_transferred_catalog_mode(base,tenant,migrate,None)
    }
    pub(crate) fn open_transferred_catalog_bound(base:&Path,tenant:&str,migrate:bool,binding:&str)->Result<(String,super::super::page_tenant_tx::TenantRuntime)>{
        Self::open_transferred_catalog_mode(base,tenant,migrate,Some(binding))
    }
    fn open_transferred_catalog_mode(base:&Path,tenant:&str,migrate:bool,binding:Option<&str>)->Result<(String,super::super::page_tenant_tx::TenantRuntime)>{
        use super::super::page_tenant_tx::{TenantRuntime,MigrationLink};
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config{tenant:String,authority_store:String,witness:Binding}
        fn inside(root:&Path,p:&Path,dir:bool)->Result<PathBuf>{
            if !p.is_absolute(){return Err("transfer absolute path required".into());}
            let m=fs::symlink_metadata(p).map_err(|_|"transfer path missing")?;
            if m.file_type().is_symlink()||if dir{!m.is_dir()}else{!m.is_file()}{return Err("transfer path type".into());}
            let cp=fs::canonicalize(p).map_err(|_|"transfer canonical path")?;
            if cp==root||!cp.starts_with(root){return Err("transfer path outside tenant".into());}
            Ok(cp)
        }
        let base=fs::canonicalize(base).map_err(|_|"transfer tenant base")?;
        let lab=inside(&base,&base.join("d0s-v4-lab"),true)?;
        crate::instance_backup::absent(&lab.join("catalog.json"))?;
        let config=inside(&lab,&lab.join("catalog-transfer.json"),false)?;
        if fs::metadata(&config).map_err(|_|"transfer config metadata")?.len()>32768{return Err("transfer config quota".into());}
        use std::io::Read;
        let mut config_bytes=Vec::new();
        fs::File::open(&config).map_err(|_|"transfer config open")?.take(32769).read_to_end(&mut config_bytes).map_err(|_|"transfer config read")?;
        if config_bytes.len()>32768{return Err("transfer config quota".into());}
        if binding.is_some_and(|b|b!=format!("transfer-v1:{}",hash(&config_bytes))){
            return Err("loaded transfer config binding mismatch".into());
        }
        let mut c:Config=serde_json::from_slice(&config_bytes).map_err(|_|"transfer config decode")?;
        let dest:[u8;16]=hex::decode(&c.authority_store).map_err(|_|"transfer authority ID")?.try_into().map_err(|_|"transfer authority ID length")?;
        if c.tenant!=tenant||hex::encode(dest)!=c.authority_store{return Err("transfer tenant or authority mismatch".into());}
        let (raw,old)=Self::open_lab_all_mode(&base,tenant,false)?;
        let backends:BTreeMap<_,_>=old.into_iter().map(|b|(b.table_name().to_owned(),b)).collect();
        let key=Zeroizing::new(crate::registry::read_key(&inside(&lab,&lab.join("authority.key"),false)?)?);
        let mut key_hashes=BTreeSet::from([hash(&*key)]);
        for name in backends.keys(){
            let dir=if backends.len()==1{lab.clone()}else{inside(&lab,&lab.join("tables").join(name),true)?};
            for n in ["source.key","target.key","coordinator.key"]{
                let k=Zeroizing::new(crate::registry::read_key(&inside(&dir,&dir.join(n),false)?)?);
                if !key_hashes.insert(hash(&*k)){return Err("transfer distinct master keys required".into());}
            }
        }
        c.witness.signer_key=inside(&lab,&c.witness.signer_key,false)?;
        c.witness.token_file=inside(&lab,&c.witness.token_file,false)?;
        if let Some(p)=&c.witness.tls_ca_file{c.witness.tls_ca_file=Some(inside(&lab,p,false)?);}
        let authority=WitnessedPages::open(BTreeStore::open(&inside(&lab,&lab.join("authority"),true)?,dest,&*key)?,c.witness)?;
        let head=authority.witness.head()?.ok_or("transfer authority not enrolled")?;
        let plan_path=lab.join("transfer-plan.json");
        let plan=match fs::symlink_metadata(&plan_path){
            Ok(_)=>TransferPlan::read(&inside(&lab,&plan_path,false)?)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound&&migrate&&head.pending.is_none()&&pin(&head.state)?.generation==0=>{
                let plan=TransferPlan::create(&raw,dest,&backends)?;
                plan.write_new(&plan_path)?;plan
            },
            _=>return Err("transfer plan missing or unreadable".into()),
        };
        plan.check(&raw,dest,&backends)?;
        let already_published=head.pending.is_some()||pin(&head.state)?.generation!=0;
        let mut links=vec![];
        for (name,b)in &backends{
            let ct=b.controller();
            let planned=plan.tables.get(name).ok_or("transfer plan missing table")?;
            let (p,r)=if migrate&&!already_published{
                plan.check(&raw,dest,&backends)?;
                ct.transfer_expected(dest,"operator",Some(&planned.prior))?
            }else{
                let(p,r)=ct.current()?;
                if r.phase!=Phase::Transferred||r.destination.as_deref()!=Some(plan.destination.as_str()){return Err("transfer not complete".into());}
                ct.fence(&r)?;ct.verify_target(&r)?;ct.coordinator.witness.verify(&state(&p))?;
                (p,r)
            };
            let retired=ct.coordinator.witness.head()?.ok_or("transfer retired head missing")?;
            if retired.pending.is_some()||retired.state!=state(&p){return Err("transfer retired head changed".into());}
            links.push(MigrationLink{source_store:r.source_store,coordinator_store:planned.coordinator.clone(),target_store:r.target_store,destination:plan.destination.clone(),active:r.active,retired,audit_hash:r.audit_hash,audit_count:r.seq});
        }
        plan.check(&raw,dest,&backends)?;
        let items=backends.into_values().zip(links).map(|(b,l)|(b.target,b.adapter,l)).collect();
        let runtime=TenantRuntime::from_transferred(authority,items,migrate)?;
        Ok((raw,runtime))
    }
    pub(crate) fn open_lab_all(base:&Path,tenant:&str)->Result<(String,Vec<Self>)>{Self::open_lab_all_mode(base,tenant,true)}
    fn open_lab_all_mode(base:&Path,tenant:&str,active:bool)->Result<(String,Vec<Self>)>{
        let base=fs::canonicalize(base).map_err(|_|"lab tenant base")?;
        let lab=base.join("d0s-v4-lab");
        let m=fs::symlink_metadata(&lab).map_err(|_|"lab directory missing")?;
        if !m.is_dir()||m.file_type().is_symlink(){return Err("lab directory type".into());}
        let lab=fs::canonicalize(lab).map_err(|_|"lab canonical path")?;
        if lab==base||!lab.starts_with(&base){return Err("lab path escapes tenant".into());}
        let source=lab.join("app.un0");
        let m=fs::symlink_metadata(&source).map_err(|_|"lab source missing")?;
        if !m.is_file()||m.file_type().is_symlink()||m.len()>65536{return Err("lab source quota or type".into());}
        let raw=fs::read_to_string(&source).map_err(|_|"lab source read")?;
        let body=crate::project::source_body(&raw,false)?;
        let program=un0_core::parse(&body)?;
        let mut names=BTreeSet::new();
        for stmt in &program{
            match stmt{
                un0_core::Statement::Table(name,_,_)=>{
                    if name=="sys"||name.is_empty()||name.len()>32||
                        !name.as_bytes()[0].is_ascii_lowercase()||
                        !name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_')||
                        !names.insert(name.clone())||names.len()>8{
                        return Err("invalid lab table name or count".into());
                    }
                }
                un0_core::Statement::Function(_)=>{},
                _=>return Err("mixed lab declarations".into()),
            }
        }
        if names.is_empty(){return Err("lab table required".into());}
        let mut backends=vec![];
        let mut ids=BTreeSet::new();
        for name in &names{
            let selected=if names.len()==1{None}else{Some(name.as_str())};
            let (loaded,backend)=Self::open_lab_selected_mode(&base,tenant,selected,active)?;
            if loaded!=raw||backend.table_name()!=name||backend.store_ids().iter().any(|id|!ids.insert(*id)){
                return Err("lab catalog identity mismatch".into());
            }
            backends.push(backend);
        }
        Ok((raw,backends))
    }
    fn open_lab_selected(base:&Path,tenant:&str,selected:Option<&str>)->Result<(String,Self)>{Self::open_lab_selected_mode(base,tenant,selected,true)}
    fn open_lab_selected_mode(base:&Path,tenant:&str,selected:Option<&str>,active:bool)->Result<(String,Self)>{
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            tenant: String,
            source_store: String,
            target_store: String,
            coordinator_store: String,
            indexes: Vec<String>,
            source_witness: Binding,
            coordinator_witness: Binding,
        }
        fn inside(root: &Path, p: &Path, is_dir: bool) -> Result<PathBuf> {
            if !p.is_absolute() {
                return Err("lab absolute path required".into());
            }
            let m = fs::symlink_metadata(p).map_err(|_| "lab path missing")?;
            if m.file_type().is_symlink() || (is_dir && !m.is_dir()) || (!is_dir && !m.is_file()) {
                return Err("lab path type".into());
            }
            let cp = fs::canonicalize(p).map_err(|_| "lab canonical path")?;
            if cp == root || !cp.starts_with(root) {
                return Err("lab path escapes tenant directory".into());
            }
            Ok(cp)
        }
        fn id(s: &str) -> Result<[u8; 16]> {
            let id: [u8; 16] = hex::decode(s)
                .map_err(|_| "lab store id")?
                .try_into()
                .map_err(|_| "lab store id length")?;
            if hex::encode(id) != s {
                return Err("lab store id canonical".into());
            }
            Ok(id)
        }
        fn binding(root: &Path, mut b: Binding) -> Result<Binding> {
            b.signer_key = inside(root, &b.signer_key, false)?;
            b.token_file = inside(root, &b.token_file, false)?;
            if let Some(p) = &b.tls_ca_file {
                b.tls_ca_file = Some(inside(root, p, false)?);
            }
            Ok(b)
        }
        let base = fs::canonicalize(base).map_err(|_| "lab tenant base")?;
        let common=inside(&base,&base.join("d0s-v4-lab"),true)?;
        let lab=if let Some(name)=selected{
            if name.is_empty()||name.len()>32||!name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_'){return Err("invalid selected lab table".into());}
            let tables=inside(&common,&common.join("tables"),true)?;
            inside(&tables,&tables.join(name),true)?
        }else{common.clone()};
        let config = inside(&lab, &lab.join("runtime.json"), false)?;
        if fs::metadata(&config)
            .map_err(|_| "lab config metadata")?
            .len()
            > 32768
        {
            return Err("lab config quota".into());
        }
        let c: Config = serde_json::from_slice(&fs::read(&config).map_err(|_| "lab config read")?)
            .map_err(|_| "lab config decode")?;
        if c.tenant != tenant {
            return Err("lab tenant mismatch".into());
        }
        let ids = [
            id(&c.source_store)?,
            id(&c.target_store)?,
            id(&c.coordinator_store)?,
        ];
        if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
            return Err("lab store identity collision".into());
        }
        let source_file=inside(&common,&common.join("app.un0"),false)?;
        if fs::metadata(&source_file)
            .map_err(|_| "lab source metadata")?
            .len()
            > 65536
        {
            return Err("lab source quota".into());
        }
        let raw = fs::read_to_string(source_file).map_err(|_| "lab source read")?;
        let indexes: Vec<_> = c.indexes.iter().map(String::as_str).collect();
        let adapter=Adapter::parse_selected(&raw,&indexes,selected)?;
        let sk = Zeroizing::new(crate::registry::read_key(&inside(
            &lab,
            &lab.join("source.key"),
            false,
        )?)?);
        let tk = Zeroizing::new(crate::registry::read_key(&inside(
            &lab,
            &lab.join("target.key"),
            false,
        )?)?);
        let ck = Zeroizing::new(crate::registry::read_key(&inside(
            &lab,
            &lab.join("coordinator.key"),
            false,
        )?)?);
        if *sk == *tk || *sk == *ck || *tk == *ck {
            return Err("lab separate master keys required".into());
        }
        let sb = binding(&lab, c.source_witness)?;
        let cb = binding(&lab, c.coordinator_witness)?;
        if sb.signer_key == cb.signer_key {
            return Err("lab separate signer keys required".into());
        }
        let source = WitnessedPages::open(
            BTreeStore::open(&inside(&lab, &lab.join("source"), true)?, ids[0], &*sk)?,
            sb,
        )?;
        let target = BTreeStore::open(&inside(&lab, &lab.join("target"), true)?, ids[1], &*tk)?;
        let coordinator = WitnessedPages::open(
            BTreeStore::open(&inside(&lab, &lab.join("coordinator"), true)?, ids[2], &*ck)?,
            cb,
        )?;
        let backend = Self {
            source,
            target,
            coordinator,
            adapter,
        };
        if active{backend.check_source(&raw)?;}
        Ok((raw, backend))
    }
}

#[cfg(all(test, feature = "d0s-v4-lab"))]
fn runtime_fixture_lab(
    root: &Path,
    tp: &Path,
    cp: &Path,
    source_id: [u8; 16],
    source_binding: &Binding,
    coordinator_binding: &Binding,
    raw: &str,
) -> Result<(String, RuntimeBackend, crate::dos::Database, PathBuf)> {
    let base = root.join("runtime-root");
    crate::registry::Root::create(&base)?;
    let registry = crate::registry::Root::open(&base)?;
    registry.create_tenant("lab")?;
    let tenant = registry.tenant("lab")?;
    assert!(tenant.require_legacy_backend().is_ok());
    let lab = tenant.base.join("d0s-v4-lab");
    fs::create_dir(&lab).map_err(|_| "lab fixture directory")?;
    assert!(tenant.require_legacy_backend().is_err());
    fn private_file(p: &Path, data: &[u8]) -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(p)
            .and_then(|mut f| f.write_all(data))
            .map_err(|_| "lab fixture file".into())
    }
    for (name, src, key) in [
        ("source", root, [66; 32]),
        ("target", tp, [154; 32]),
        ("coordinator", cp, [151; 32]),
    ] {
        let dest = lab.join(name);
        fs::create_dir(&dest).map_err(|_| "lab fixture store")?;
        for entry in fs::read_dir(src).map_err(|_| "lab fixture scan")? {
            let entry = entry.map_err(|_| "lab fixture entry")?;
            let name = entry.file_name();
            if name.to_str().is_some_and(valid_hash) {
                fs::copy(entry.path(), dest.join(name)).map_err(|_| "lab fixture copy")?;
            }
        }
        private_file(&lab.join(format!("{name}.key")), &key)?;
    }
    let binding = |b: &Binding, name: &str| -> Result<serde_json::Value> {
        let signer = lab.join(format!("{name}.signer"));
        let token = lab.join(format!("{name}.token"));
        private_file(
            &signer,
            &fs::read(&b.signer_key).map_err(|_| "lab fixture signer")?,
        )?;
        private_file(
            &token,
            &fs::read(&b.token_file).map_err(|_| "lab fixture token")?,
        )?;
        Ok(
            serde_json::json!({"mode":b.mode,"stream":b.stream,"endpoint":b.endpoint,"signer_key":signer,"token_file":token,"receipt_public_key":b.receipt_public_key}),
        )
    };
    private_file(&lab.join("app.un0"), raw.as_bytes())?;
    let mut config = serde_json::json!({
        "tenant":"lab","source_store":hex::encode(source_id),"target_store":hex::encode([152;16]),"coordinator_store":hex::encode([57;16]),
        "indexes":["stock","amount","by_name_stock=name+stock"],"source_witness":binding(source_binding,"source")?,"coordinator_witness":binding(coordinator_binding,"coordinator")?
    });
    let config_path = lab.join("runtime.json");
    private_file(&config_path, encode(&config)?.as_bytes())?;
    assert!(RuntimeBackend::open_lab(&tenant.base, "wrong").is_err());
    config["target_store"] = serde_json::Value::String(hex::encode(source_id));
    fs::write(&config_path, encode(&config)?).map_err(|_| "lab config fixture")?;
    assert!(RuntimeBackend::open_lab(&tenant.base, "lab").is_err());
    config["target_store"] = serde_json::Value::String(hex::encode([152; 16]));
    fs::write(&config_path, encode(&config)?).map_err(|_| "lab config fixture restore")?;
    let (source, backend) = RuntimeBackend::open_lab(&tenant.base, "lab")?;
    Ok((source, backend, tenant.data, tenant.base.join("app.d0s")))
}


#[cfg(feature="d0s-v4-lab")]
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferTable{
    source:String,target:String,coordinator:String,prior:State,active:State,seq:u64,
}
#[cfg(feature="d0s-v4-lab")]
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferPlan{
    destination:String,source_hash:String,tables:BTreeMap<String,TransferTable>,
}
#[cfg(feature="d0s-v4-lab")]
impl TransferPlan{
    fn create(raw:&str,dest:[u8;16],backends:&BTreeMap<String,RuntimeBackend>)->Result<Self>{
        if backends.is_empty()||backends.len()>8{return Err("transfer table count".into());}
        let mut ids=BTreeSet::from([dest]);let mut tables=BTreeMap::new();
        for(name,b)in backends{
            if name!=b.table_name()||!b.adapter.runtime_source_matches(raw)||b.store_ids().iter().any(|id|!ids.insert(*id)){return Err("transfer preflight binding".into());}
            let ct=b.controller();let(p,r)=ct.current()?;
            if r.phase!=Phase::Live{return Err("transfer preflight not live".into());}
            ct.fence(&r)?;ct.verify_target(&r)?;
            ct.coordinator.witness.verify(&state(&p))?;
            tables.insert(name.clone(),TransferTable{source:r.source_store,target:r.target_store,coordinator:hex::encode(b.coordinator.store.objects.store),prior:state(&p),active:r.active,seq:r.seq});
        }
        Ok(Self{destination:hex::encode(dest),source_hash:hash(raw.as_bytes()),tables})
    }
    fn write_new(&self,path:&Path)->Result<()>{
        use std::io::Write;
        let parent=path.parent().ok_or("transfer plan parent")?;
        crate::instance_backup::real_dir(parent)?;
        let mut opts=std::fs::OpenOptions::new();opts.create_new(true).write(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let data=encode(self)?;
        opts.open(path).and_then(|mut f|{f.write_all(data.as_bytes())?;f.sync_all()}).map_err(|_|"transfer plan write")?;
        crate::instance_backup::sync_dir(parent)?;
        Ok(())
    }
    fn read(path:&Path)->Result<Self>{
        let m=fs::symlink_metadata(path).map_err(|_|"transfer plan absent")?;
        if !m.is_file()||m.file_type().is_symlink()||m.len()>32768{return Err("transfer plan metadata".into());}
        let raw=fs::read_to_string(path).map_err(|_|"transfer plan read")?;
        decode(&raw)
    }
    fn check(&self,raw:&str,dest:[u8;16],backends:&BTreeMap<String,RuntimeBackend>)->Result<()>{
        if self.destination!=hex::encode(dest)||self.source_hash!=hash(raw.as_bytes())||self.tables.len()!=backends.len()||backends.is_empty()||backends.len()>8{return Err("transfer plan identity".into());}
        let mut ids=BTreeSet::from([dest]);
        for(name,b)in backends{
            let e=self.tables.get(name).ok_or("transfer plan missing table")?;
            if name!=b.table_name()||!b.adapter.runtime_source_matches(raw)||b.store_ids().iter().any(|id|!ids.insert(*id))||e.coordinator!=hex::encode(b.coordinator.store.objects.store){return Err("transfer plan binding".into());}
            let ct=b.controller();let h=ct.coordinator.witness.head()?.ok_or("transfer coordinator absent")?;
            let (p,r)=if let Some(pending)=&h.pending{
                if pending.before!=e.prior{return Err("transfer pending predecessor".into());}
                let p=pin(&pending.after)?;let r=ct.load_at(&p)?;(p,r)
            }else{let p=pin(&h.state)?;let r=ct.load_at(&p)?;(p,r)};
            if r.source_store!=e.source||r.target_store!=e.target||r.active!=e.active{return Err("transfer plan data changed".into());}
            match r.phase{
                Phase::Live if h.pending.is_none()&&state(&p)==e.prior&&r.seq==e.seq=>{},
                Phase::Transferred if r.destination.as_deref()==Some(self.destination.as_str())&&e.seq.checked_add(1)==Some(r.seq)&&ct.coordinator.store.previous(&p)?.as_deref()==Some(e.prior.sha256.as_str())=>{},
                _=>return Err("transfer plan stale or incompatible".into()),
            }
            ct.fence(&r)?;ct.verify_target(&r)?;
        }
        Ok(())
    }
}
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) fn multi_runtime_probe(root:&Path,bindings:Vec<Binding>)->Result<()>{
    use super::super::un0_adapter::Op;
    use un0_core::Value;
    let raw=r#"
table inventory = recordset("name:text","quantity:int") {
  page "Inventory"
  route "/inventory"
  permit "read" "viewer"
  permit "write" "editor"
  permit "delete" "owner"
  index by_name_quantity(name, quantity)
  on get { let matched = select inventory where name == "Cable" and quantity >= 1 rows matched }
}
table customers = recordset("name:text","active:bool") {
  page "Customers"
  route "/customers"
  permit "read" "owner"
  permit "write" "owner"
  permit "delete" "owner"
  index by_active_name(active, name)
  on get { let linked = select customers join inventory on customers.name = inventory.name where right_quantity >= 1 rows linked }
}
"#;
    if bindings.len()!=5{return Err("multi fixture bindings".into());}

    let instance=root.join("instance");
    crate::registry::Root::create(&instance)?;
    let registry=crate::registry::Root::open(&instance)?;
    registry.create_tenant("lab")?;
    let base=registry.tenant("lab")?.base;
    let lab=base.join("d0s-v4-lab");
    fs::create_dir(&lab).map_err(|_|"fixture lab")?;
    fs::create_dir(lab.join("tables")).map_err(|_|"fixture tables")?;
    fs::write(lab.join("app.un0"),raw).map_err(|_|"fixture source")?;
    let write_key=|p:&Path,k:u8|->Result<()>{
        use std::io::Write;
        let mut o=std::fs::OpenOptions::new();o.create_new(true).write(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}
        o.open(p).and_then(|mut f|f.write_all(&[k;32])).map_err(|_|"fixture key write".into())
    };
    let binding_json=|dir:&Path,label:&str,b:&Binding|->Result<serde_json::Value>{
        let signer=dir.join(format!("{label}.signer"));
        let token=dir.join(format!("{label}.token"));
        fs::copy(&b.signer_key,&signer).map_err(|_|"fixture signer copy")?;
        fs::copy(&b.token_file,&token).map_err(|_|"fixture token copy")?;
        #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;for p in [&signer,&token]{fs::set_permissions(p,fs::Permissions::from_mode(0o600)).map_err(|_|"fixture permissions")?;}}
        Ok(serde_json::json!({"mode":b.mode,"stream":b.stream,"endpoint":b.endpoint,"signer_key":signer,"token_file":token,"receipt_public_key":b.receipt_public_key,"tls_ca_file":null}))
    };
    let json_file=|p:&Path,v:serde_json::Value|->Result<()>{
        fs::write(p,serde_json::to_vec(&v).map_err(|_|"fixture JSON encode")?).map_err(|_|"fixture JSON write".into())
    };
    let mut backends=vec![];
    for (i,name) in ["inventory","customers"].iter().enumerate(){
        let source_id=[169+i as u8*3;16];
        let target_id=[170+i as u8*3;16];
        let coord_id=[171+i as u8*3;16];
        let dir=lab.join("tables").join(name);fs::create_dir(&dir).map_err(|_|"multi table dir")?;
        let sp=dir.join("source");let tp=dir.join("target");let cp=dir.join("coordinator");
        for p in [&sp,&tp,&cp]{fs::create_dir(p).map_err(|_|"multi store dir")?;}

        write_key(&dir.join("source.key"),179+i as u8*3)?;
        write_key(&dir.join("target.key"),180+i as u8*3)?;
        write_key(&dir.join("coordinator.key"),181+i as u8*3)?;
        json_file(&dir.join("runtime.json"),serde_json::json!({"tenant":"lab","source_store":hex::encode(source_id),"target_store":hex::encode(target_id),"coordinator_store":hex::encode(coord_id),"indexes":[],"source_witness":binding_json(&dir,"source",&bindings[i*2])?,"coordinator_witness":binding_json(&dir,"coordinator",&bindings[i*2+1])?}))?;
        let old=Adapter::parse_selected(raw,&[],Some(name))?;
        let new=Adapter::parse_selected(raw,&[],Some(name))?;
        let schema=old.evolution_schema();
        let plan=Evolution::new(schema.clone(),schema.clone(),schema.fields.iter().map(|f|Column::Existing(f.name.clone())).collect())?;
        let source=WitnessedPages::open(BTreeStore::open(&sp,source_id,&[179+i as u8*3;32])?,bindings[i*2].clone())?;
        let target=BTreeStore::open(&tp,target_id,&[180+i as u8*3;32])?;
        let coordinator=WitnessedPages::open(BTreeStore::open(&cp,coord_id,&[181+i as u8*3;32])?,bindings[i*2+1].clone())?;
        let p0=source.enroll()?;
        coordinator.enroll()?;
        let table=Indexed{store:&source.store};
        let mut m=table.init_plan(&p0,&schema)?;
        m.push(old.migration_metadata(name,&schema,1)?);
        let before=source.transact(&p0,m)?;
        let after=plan.adapter_candidate(&source.store,&before,&old,&target,&new)?;
        {
            let ct=Controller{source:&source,target:&target,coordinator:&coordinator,adapter:&new};
            let frozen=ct.begin(&plan,&before,&old,&after,"fixture",None)?;
            let trial=ct.transition(&frozen,Phase::Trial,"fixture")?;
            ct.transition(&trial,Phase::Live,"fixture")?;
        }
        backends.push(RuntimeBackend{source,target,coordinator,adapter:new});
    }
    let path=root.join("unused-legacy.d0s");
    crate::dos::Database::init(&path,&[185;32])?;
    let bytes=fs::read(&path).map_err(|_|"multi legacy read")?;
    let apps=crate::app::Applications::new_v4_multi(raw.into(),crate::dos::Database::from_secret(path.clone(),&[185;32])?,backends)?;
    let a=apps.route("/inventory").ok_or("inventory route")?;
    let b=apps.route("/customers").ok_or("customer route")?;
    assert!(apps.read_view(b,"alice","viewer","").is_err());
    let id=a.change(&apps,"alice","editor","create",0,0,vec![Value::Text("Cable".into()),Value::Int(4)])?;
    assert_eq!(id,1);
    assert!(b.change(&apps,"alice","editor","create",0,0,vec![Value::Text("Cable".into()),Value::Bool(true)]).is_err());
    let id2=b.change(&apps,"alice","owner","create",0,0,vec![Value::Text("Cable".into()),Value::Bool(true)])?;
    assert_eq!(id2,1);
    let (ar,out)=apps.read_view(a,"alice","viewer","")?;
    assert_eq!(ar.len(),1);
    assert_eq!(out.query_views[0].1.rows[0].values[0],Value::Text("Cable".into()));
    let (br,joined)=apps.read_view(b,"alice","owner","")?;
    assert_eq!(br[0].values[0],Value::Text("Cable".into()));
    assert_eq!(joined.query_views[0].1.rows.len(),1); assert_eq!(joined.query_views[0].1.rows[0].values[3],Value::Int(4));
    a.change(&apps,"alice","editor","update",1,1,vec![Value::Text("Cable".into()),Value::Int(0)])?;
    let (_,out)=apps.read_view(a,"alice","viewer","")?;
    assert!(out.query_views[0].1.rows.is_empty());
    let (br,joined)=apps.read_view(b,"alice","owner","")?;
    assert_eq!(br[0].revision,1); assert!(joined.query_views[0].1.rows.is_empty());
    assert_eq!(fs::read(&path).map_err(|_|"multi legacy read")?,bytes);


    let backends=apps.into_v4_fixture()?;
    let dest=[175;16];
    let dir=lab.join("authority");
    fs::create_dir(&dir).map_err(|_|"fixture catalog authority directory")?;
    write_key(&lab.join("authority.key"),193)?;
    json_file(&lab.join("catalog-transfer.json"),serde_json::json!({"tenant":"lab","authority_store":hex::encode(dest),"witness":binding_json(&lab,"catalog",&bindings[4])?}))?;
    let authority=WitnessedPages::open(BTreeStore::open(&dir,dest,&[193;32])?,bindings[4].clone())?;
    authority.enroll()?;
    assert!(RuntimeBackend::open_transferred_catalog(&base,"lab",false).is_err());
    let plan=TransferPlan::create(raw,dest,&backends)?;
    let plan_path=lab.join("transfer-plan.json");
    plan.write_new(&plan_path)?;
    assert!(plan.write_new(&plan_path).is_err());
    let plan=TransferPlan::read(&plan_path)?;
    assert!(plan.check(raw,[176;16],&backends).is_err());
    plan.check(raw,dest,&backends)?;
    let mut bad=plan.clone();bad.tables.pop_last();assert!(bad.check(raw,dest,&backends).is_err());
    // Retire the first table but stop with the second only prepared.
    for (i,b) in backends.values().enumerate(){
        let ct=b.controller();
        let (oldp,oldr)=ct.current()?;
        let mut candidate=oldr.clone();
        candidate.phase=Phase::Transferred;candidate.destination=Some(hex::encode(dest));
        let h=ct.coordinator.prepare(&oldp,ct.append_plan(candidate,"fixture","transfer",None)?)?;
        assert!(b.rows("owner").is_err());
        assert!(b.change("alice","owner","delete",1,1,vec![]).is_err());
        assert!(ct.transfer([176;16],"fixture").is_err());
        assert_eq!(ct.coordinator.witness.head()?.as_ref(),Some(&h));
        assert_eq!(authority.current()?.generation,0);
        TransferPlan::read(&plan_path)?.check(raw,dest,&backends)?;
        let planned=plan.tables.get(b.table_name()).ok_or("fixture plan missing")?;
        assert!(ct.transfer_expected(dest,"fixture",Some(&state(&ct.coordinator.store.genesis()?))).is_err());
        if i==0{
            let(p,r)=ct.transfer_expected(dest,"fixture",Some(&planned.prior))?;
            assert_eq!(r.active,oldr.active);assert_eq!(ct.transfer(dest,"fixture")?.0,p);
        }
    }
    assert!(RuntimeBackend::open_transferred_catalog(&base,"lab",false).is_err());
    drop(backends);drop(authority);
    if let Some(exe)=std::env::var_os("UN0_CATALOG_CLI_EXE"){
        let invoke=||->Result<()>{
            let out=std::process::Command::new(&exe).arg("d0s-v4-lab-migrate").arg(&instance).arg("lab").arg("--isolated-approved").output().map_err(|_|"fixture migration CLI launch")?;
            if !out.status.success()||!String::from_utf8_lossy(&out.stdout).contains("D0S_CATALOG_MIGRATION_COMPLETE"){return Err(format!("fixture migration CLI rejected: {}",String::from_utf8_lossy(&out.stderr)));}
            Ok(())
        };
        invoke()?;invoke()?;
        println!("D0S_TRANSFER_CLI_TWO_PROCESSES_PASS");
    }
    let config_path=lab.join("catalog-transfer.json");
    let raw_config=fs::read(&config_path).map_err(|_|"fixture transfer config read")?;
    let config_binding=format!("transfer-v1:{}",hash(&raw_config));
    let mut altered_config=raw_config.clone();altered_config.push(b' ');
    fs::write(&config_path,&altered_config).map_err(|_|"fixture transfer config change")?;
    assert!(RuntimeBackend::open_transferred_catalog_bound(&base,"lab",true,&config_binding).is_err());
    fs::write(&config_path,&raw_config).map_err(|_|"fixture transfer config restore")?;
    let (loaded,runtime)=RuntimeBackend::open_transferred_catalog_bound(&base,"lab",true,&config_binding)?;
    println!("D0S_TRANSFER_CATALOG_LOADED_CONFIG_BINDING_PASS");
    assert_eq!(loaded,raw);
    let ticket=runtime.current_ticket()?;
    drop(runtime);
    let (_,runtime)=RuntimeBackend::open_transferred_catalog(&base,"lab",false)?;
    assert_eq!(runtime.current_ticket()?,ticket);
    drop(runtime);
    let (_,runtime)=RuntimeBackend::open_transferred_catalog(&base,"lab",true)?;
    assert_eq!(runtime.current_ticket()?,ticket);
    assert!(RuntimeBackend::open_lab_all(&base,"lab").is_err());
    println!("D0S_TRANSFER_DISK_COMMAND_RESUME_REOPEN_PASS");

    let backup=root.join("transferred-backup");
    let n=crate::catalog_backup::backup(&base,"lab",&backup)?;
    assert!(n>0);
    let retired=plan.tables.get("inventory").ok_or("fixture inventory plan")?;
    let (_,bs)=RuntimeBackend::open_lab_all_mode(&base,"lab",false)?;
    let b=bs.iter().find(|b|b.table_name()=="inventory").ok_or("fixture inventory")?;
    let (p,_)=b.controller().current()?;
    assert_ne!(retired.prior,state(&p));
    let object=lab.join("tables/inventory/coordinator").join(&p.digest);
    drop(bs);drop(runtime);
    fs::remove_file(&object).map_err(|_|"fixture remove retired coordinator")?;
    assert!(RuntimeBackend::open_transferred_catalog(&base,"lab",false).is_err());
    assert_eq!(crate::catalog_backup::restore(&base,"lab",&backup)?,1);
    let (_,runtime)=RuntimeBackend::open_transferred_catalog(&base,"lab",false)?;
    println!("D0S_TRANSFERRED_AUDIT_BACKUP_RESTORE_PASS objects={n}");

    let kit=root.join("private-transfer-recovery");
    let kit_count=crate::catalog_backup::export_recovery(&base,"lab",&kit)?;
    let quarantine=root.join("quarantined-transfer");
    drop(runtime);
    fs::rename(&lab,&quarantine).map_err(|_|"fixture quarantine transfer")?;
    assert!(RuntimeBackend::open_transferred_catalog(&base,"lab",false).is_err());
    assert_eq!(crate::catalog_backup::restore_layout(&base,"lab",&backup,&kit)?,n);
    let (_,runtime)=RuntimeBackend::open_transferred_catalog(&base,"lab",false)?;
    println!("D0S_TRANSFER_COMPLETE_LAYOUT_RECOVERY_PASS objects={n} private_files={kit_count}");
    let apps=crate::app::Applications::new_tenant_catalog(raw.into(),crate::dos::Database::from_secret(path.clone(),&[185;32])?,runtime)?;
    let a=apps.route("/inventory").ok_or("transferred inventory")?;
    let b=apps.route("/customers").ok_or("transferred customers")?;
    let (rows,_)=apps.read_view(a,"alice","owner","")?;
    assert_eq!(rows[0].id,1);assert_eq!(rows[0].revision,2);assert_eq!(rows[0].values[1],Value::Int(0));
    let (rows,_)=apps.read_view(b,"alice","owner","")?;
    assert_eq!(rows[0].id,1);assert_eq!(rows[0].revision,1);
    let ticket=format!("{}:{}",apps.catalog_ticket()?.ok_or("transferred ticket")?,"a".repeat(64));
    assert_eq!(apps.change_ticket(a,"alice","owner","create",0,0,vec![Value::Text("New".into()),Value::Int(1)],Some(&ticket))?,2);
    assert_eq!(fs::read(&path).map_err(|_|"multi legacy read")?,bytes);
    println!("D0S_SIGNED_OLD_COORDINATOR_TRANSFER_CATALOG_PASS");
    println!("D0S_SIGNED_MULTI_TABLE_RUNTIME_AND_GET_VIEW_PASS");
    Ok(())
}
