use super::*;
// Process-local proof cache. It contains only previously authenticated metadata,
// never decrypted row values. Lifetime tied to the exact store/key instance.
pub(super) struct VerifiedCache<'a> {
    store: &'a BTreeStore,
    pin: Pin,
    nodes: BTreeMap<String, (Child, Vec<Child>)>,
    estimated: usize,
}
impl<'a> VerifiedCache<'a> {
    fn insert(&mut self, c: Child, children: Vec<Child>) -> Result<()> {
        let estimate = |c: &Child| 256 + c.min.len() + c.max.len() + c.page.digest.len();
        let cost = estimate(&c) + children.iter().map(estimate).sum::<usize>() + 128;
        self.estimated = self
            .estimated
            .checked_add(cost)
            .ok_or("cache size overflow")?;
        if self.estimated > 64 * 1024 * 1024 || self.nodes.len() >= MAX_NODES {
            return Err("cache budget exceeded".into());
        }
        if self
            .nodes
            .insert(c.page.digest.clone(), (c, children))
            .is_some()
        {
            return Err("cache duplicate digest".into());
        }
        Ok(())
    }
    fn collect(&mut self, c: Child) -> Result<usize> {
        let children = match self.store.read(&c)? {
            Node::Leaf { .. } => vec![],
            Node::Branch { children } => children,
        };
        self.insert(c.clone(), children.clone())?;
        if children.is_empty() {
            return Ok(c.count);
        }
        let mut count = 0usize;
        for child in children {
            count = count
                .checked_add(self.collect(child)?)
                .ok_or("cache count overflow")?;
        }
        if count != c.count {
            return Err("cache count mismatch".into());
        }
        Ok(count)
    }
    pub(super) fn build(store: &'a BTreeStore, pin: &Pin) -> Result<Self> {
        let mut cache = Self {
            store,
            pin: pin.clone(),
            nodes: BTreeMap::new(),
            estimated: 0,
        };
        if let Some(root) = store.root(pin)? {
            cache.collect(root)?;
        }
        Ok(cache)
    }
    fn scan(&self, c: &Child, seen: &mut BTreeSet<String>, hits: &mut usize) -> Result<usize> {
        if !seen.insert(c.page.digest.clone()) || seen.len() > MAX_NODES {
            return Err("cached scan duplicate or quota".into());
        }
        let children = if let Some((old, children)) = self.nodes.get(&c.page.digest) {
            if old != c {
                return Err("cached metadata mismatch".into());
            }
            // Mandatory current read of ALL referenced ciphertext, including
            // unchanged descendants. Never trust existence, mtime or a cached hash.
            self.store
                .objects
                .read_object(&c.page.digest, PAGE_LIMIT + HEAD + 16)?;
            *hits += 1;
            children.clone()
        } else {
            match self.store.read(c)? {
                Node::Leaf { .. } => vec![],
                Node::Branch { children } => children,
            }
        };
        if children.is_empty() {
            return Ok(c.count);
        }
        let mut count = 0usize;
        for child in children {
            count = count
                .checked_add(self.scan(&child, seen, hits)?)
                .ok_or("cached scan overflow")?;
        }
        if count != c.count {
            return Err("cached scan count mismatch".into());
        }
        Ok(count)
    }

    // Construct next cache from the exact candidate scan. Do not promote it
    // until signed commit has succeeded. Old cache remains valid on abort.
    pub(super) fn advance(&self, before: &Pin, after: &Pin) -> Result<(Self, usize, usize)> {
        if &self.pin != before {
            return Err("cache prior pin mismatch".into());
        }
        let m = self.store.manifest(after)?;
        if before.generation.checked_add(1) != Some(after.generation)
            || m.previous.as_deref() != Some(before.digest.as_str())
        {
            return Err("cache advance lineage".into());
        }
        fn walk(
            old: &VerifiedCache<'_>,
            next: &mut VerifiedCache<'_>,
            c: Child,
            hits: &mut usize,
        ) -> Result<usize> {
            let children = if let Some((prior, children)) = old.nodes.get(&c.page.digest) {
                if prior != &c {
                    return Err("cache advance metadata mismatch".into());
                }
                old.store
                    .objects
                    .read_object(&c.page.digest, PAGE_LIMIT + HEAD + 16)?;
                *hits += 1;
                children.clone()
            } else {
                match old.store.read(&c)? {
                    Node::Leaf { .. } => vec![],
                    Node::Branch { children } => children,
                }
            };
            next.insert(c.clone(), children.clone())?;
            if children.is_empty() {
                return Ok(c.count);
            }
            let mut count = 0usize;
            for child in children {
                count = count
                    .checked_add(walk(old, next, child, hits)?)
                    .ok_or("cache advance count overflow")?;
            }
            if count != c.count {
                return Err("cache advance count mismatch".into());
            }
            Ok(count)
        }
        let mut next = Self {
            store: self.store,
            pin: after.clone(),
            nodes: BTreeMap::new(),
            estimated: 0,
        };
        let mut hits = 0;
        let count = match self.store.root(after)? {
            Some(c) => walk(self, &mut next, c, &mut hits)?,
            None => 0,
        };
        Ok((next, count, hits))
    }
    fn recheck(&self) -> Result<usize> {
        let Some(root) = self.store.root(&self.pin)? else {
            if !self.nodes.is_empty() {
                return Err("cache empty root mismatch".into());
            }
            return Ok(0);
        };
        let mut hits = 0;
        let mut seen = BTreeSet::new();
        let count = self.scan(&root, &mut seen, &mut hits)?;
        if hits != self.nodes.len() || seen.len() != self.nodes.len() {
            return Err("cache incomplete recheck".into());
        }
        Ok(count)
    }

    fn verify_next(&self, before: &Pin, after: &Pin) -> Result<(usize, usize)> {
        if &self.pin != before {
            return Err("cache prior pin mismatch".into());
        }
        let m = self.store.manifest(after)?;
        if before.generation.checked_add(1) != Some(after.generation)
            || m.previous.as_deref() != Some(before.digest.as_str())
        {
            return Err("cached scan lineage".into());
        }
        // Root is independently fully authenticated even if reused.
        let Some(root) = self.store.root(after)? else {
            return Ok((0, 0));
        };
        let mut hits = 0;
        let count = self.scan(&root, &mut BTreeSet::new(), &mut hits)?;
        Ok((count, hits))
    }
}
#[test]
fn cached_full_scan_rechecks_every_ciphertext() {
    use std::sync::atomic::Ordering::Relaxed;
    let root = std::env::temp_dir().join(format!("un0-cache-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [128; 16], &[129; 32]).unwrap();
    let p0 = s.genesis().unwrap();
    let p = s
        .bulk_stream(
            &p0,
            (0..40000).map(|i| Ok((format!("k/{i:08}"), format!("value-{i}")))),
        )
        .unwrap();
    let start = std::time::Instant::now();
    let cache = VerifiedCache::build(&s, &p).unwrap();
    let build = start.elapsed().as_micros();
    let after = s
        .stage(
            &p,
            vec![Mutation::Put("k/00000001".into(), "changed".into())],
        )
        .unwrap();
    s.objects.objects_read.store(0, Relaxed);
    s.objects.bytes_read.store(0, Relaxed);
    let start = std::time::Instant::now();
    let (count, hits) = cache.verify_next(&p, &after).unwrap();
    let cached = start.elapsed().as_micros();
    let cr = s.objects.objects_read.swap(0, Relaxed);
    let cb = s.objects.bytes_read.swap(0, Relaxed);
    let start = std::time::Instant::now();
    assert_eq!(s.verify_all(&after).unwrap(), 40000);
    let full = start.elapsed().as_micros();
    let fr = s.objects.objects_read.swap(0, Relaxed);
    let fb = s.objects.bytes_read.swap(0, Relaxed);
    assert_eq!(count, 40000);
    assert!(hits > 0);
    assert!(cr >= fr && cb >= fb);
    assert!(cache.verify_next(&p0, &after).is_err());
    let old = cache
        .nodes
        .values()
        .find(|(c, _)| c.height == 0 && c.min.starts_with("k/0003"))
        .unwrap()
        .0
        .clone();
    let file = s.objects.object(&old.page.digest).unwrap();
    let original = fs::read(&file).unwrap();
    fs::remove_file(&file).unwrap();
    assert!(cache.verify_next(&p, &after).is_err());
    let mut bad = original.clone();
    bad[HEAD] ^= 1;
    fs::write(&file, bad).unwrap();
    assert!(cache.verify_next(&p, &after).is_err());
    fs::write(&file, original).unwrap();
    assert_eq!(cache.verify_next(&p, &after).unwrap().0, 40000);
    println!(
        "D0S_CACHED_FULL_PASS build_us={build} cached_us={cached} full_us={full} hits={hits} cached_reads={cr} full_reads={fr} cached_bytes={cb} full_bytes={fb} estimated_cache_bytes={}",
        cache.estimated
    );
}

pub(super) struct CachedSession<'a> {
    w: &'a WitnessedPages<BTreeStore>,
    committed: VerifiedCache<'a>,
}
impl<'a> CachedSession<'a> {
    pub(super) fn open(w: &'a WitnessedPages<BTreeStore>) -> Result<Self> {
        let p = w.current()?;
        let committed = VerifiedCache::build(&w.store, &p)?;
        w.witness.verify(&WitnessedPages::<BTreeStore>::state(&p))?;
        Ok(Self { w, committed })
    }
    pub(super) fn witnessed(&self) -> &WitnessedPages<BTreeStore> {
        self.w
    }
    pub(super) fn prepare(&self, expected: &Pin, changes: Vec<Mutation>) -> Result<Head> {
        if &self.committed.pin != expected || self.w.current()? != *expected {
            return Err("cached stale root".into());
        }
        let after = self.w.store.stage(expected, changes)?;
        let start = std::time::Instant::now();
        let (_, count, hits) = self.committed.advance(expected, &after)?;
        println!(
            "D0S_CACHE_SIGNED phase=prepare count={count} hits={hits} us={}",
            start.elapsed().as_micros()
        );
        self.w.witness.prepare(
            WitnessedPages::<BTreeStore>::state(expected),
            WitnessedPages::<BTreeStore>::state(&after),
        )
    }
    pub(super) fn resolve(&mut self, expected: &Head, commit: bool) -> Result<Pin> {
        let head = self.w.witness.head()?.ok_or("missing cached head")?;
        if &head != expected {
            return Err("cached stale pending".into());
        }
        let pending = head.pending.as_ref().ok_or("cached no pending")?;
        let before = WitnessedPages::<BTreeStore>::pin(&pending.before)?;
        let after = WitnessedPages::<BTreeStore>::pin(&pending.after)?;
        if self.committed.pin != before {
            return Err("cached pending prior mismatch".into());
        }
        let candidate = if commit {
            let start = std::time::Instant::now();
            let (next, count, hits) = self.committed.advance(&before, &after)?;
            println!(
                "D0S_CACHE_SIGNED phase=commit count={count} hits={hits} us={}",
                start.elapsed().as_micros()
            );
            Some(next)
        } else {
            self.committed.recheck()?;
            None
        };
        let chosen = if commit { after } else { before };
        self.w.witness.resolve_page_pending(&head, commit)?;
        self.w
            .witness
            .verify(&WitnessedPages::<BTreeStore>::state(&chosen))?;
        if let Some(next) = candidate {
            self.committed = next;
        }
        Ok(chosen)
    }
}
#[cfg(test)]
pub(crate) fn rolling_probe(w: &WitnessedPages<BTreeStore>) -> Result<()> {
    let mut c = CachedSession::open(w)?;
    let p = c.committed.pin.clone();
    let pending = c.prepare(&p, vec![Mutation::Put("bt/1".into(), "cache-first".into())])?;
    assert!(
        c.prepare(&p, vec![Mutation::Put("bt/1".into(), "stale".into())])
            .is_err()
    );
    let after = c.resolve(&pending, true)?;
    assert_eq!(c.committed.pin, after);
    let pending = c.prepare(&after, vec![Mutation::Put("bt/1".into(), "abort".into())])?;
    assert_eq!(c.resolve(&pending, false)?, after);
    assert_eq!(c.committed.pin, after);
    assert!(c.resolve(&pending, true).is_err());
    let pending = c.prepare(&after, vec![Mutation::Put("bt/1".into(), "updated".into())])?;
    // Damage an unchanged deep leaf after PREPARE; do not advance cache or head.
    let old = c
        .committed
        .nodes
        .values()
        .find(|(child, _)| child.height == 0 && child.min.as_str() > "bt/1")
        .ok_or("missing untouched fixture leaf")?
        .0
        .clone();
    let file = w.store.objects.object(&old.page.digest)?;
    let original = fs::read(&file).map_err(|_| "fixture read")?;
    fs::remove_file(&file).map_err(|_| "fixture remove")?;
    assert!(c.resolve(&pending, true).is_err());
    assert_eq!(c.committed.pin, after);
    assert_eq!(w.witness.head()?.as_ref(), Some(&pending));
    fs::write(&file, original).map_err(|_| "fixture restore")?;
    // Simulate loss of cache; strict recovery remains available.
    drop(c);
    let p = w.resolve(&pending, true)?;
    let c = CachedSession::open(w)?;
    assert_eq!(c.committed.pin, p);
    assert_eq!(w.get("bt/1")?.as_deref(), Some("updated"));
    println!("D0S_ROLLING_CACHE_SIGNED_COMMIT_ABORT_RECOVERY_PASS");
    Ok(())
}
