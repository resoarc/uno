//! Experimental structural delta verification. Not a replacement for full durability scrub.
use super::*;
#[derive(Debug, Default)]
struct DeltaStats {
    new_nodes: usize,
    reused_roots: usize,
}
impl BTreeStore {
    // Proof of membership in the immediately preceding authenticated tree, not just a
    // generation check (which would accept a historical but no longer live subtree).
    fn old_member(
        &self,
        old: &Child,
        wanted: &Child,
        cache: &mut BTreeMap<String, Vec<Child>>,
    ) -> Result<()> {
        let mut at = old.clone();
        loop {
            if at == *wanted {
                // Verify the reused frontier object's current bytes as well.
                self.read(&at)?;
                return Ok(());
            }
            if at.height <= wanted.height || at.min > wanted.min || at.max < wanted.max {
                return Err("reused subtree absent from prior root".into());
            }
            if !cache.contains_key(&at.page.digest) {
                let Node::Branch { children } = self.read(&at)? else {
                    return Err("old membership expected branch".into());
                };
                cache.insert(at.page.digest.clone(), children);
            }
            let children = &cache[&at.page.digest];
            at = children[Self::slot(children, &wanted.min)].clone();
        }
    }
    fn delta_walk(
        &self,
        c: &Child,
        prior: Option<&Child>,
        generation: u64,
        cache: &mut BTreeMap<String, Vec<Child>>,
        seen: &mut BTreeSet<String>,
        stats: &mut DeltaStats,
    ) -> Result<()> {
        if !seen.insert(c.page.digest.clone()) || seen.len() > MAX_NODES {
            return Err("delta duplicate or node quota".into());
        }
        if c.page.generation < generation {
            self.old_member(prior.ok_or("missing prior root")?, c, cache)?;
            stats.reused_roots += 1;
            return Ok(());
        }
        if c.page.generation != generation {
            return Err("delta invalid generation".into());
        }
        stats.new_nodes += 1;
        match self.read(c)? {
            Node::Leaf { .. } => Ok(()),
            Node::Branch { children } => {
                for child in children {
                    self.delta_walk(&child, prior, generation, cache, seen, stats)?;
                }
                Ok(())
            }
        }
    }
    // Caller must independently authenticate 'before' and establish prior full validity.
    // This proves structural integrity and old-root membership, NOT that skipped
    // descendants still exist on disk, nor that the candidate applies intended business mutations.
    pub(super) fn shadow_sample(&self, before: &Pin, after: &Pin, phase: &str) -> Result<()> {
        let start = std::time::Instant::now();
        let stats = self.verify_delta(before, after)?;
        println!(
            "D0S_SHADOW_DELTA phase={phase} generation={} new_nodes={} reused_roots={} us={}",
            after.generation,
            stats.new_nodes,
            stats.reused_roots,
            start.elapsed().as_micros()
        );
        Ok(())
    }
    fn verify_delta(&self, before: &Pin, after: &Pin) -> Result<DeltaStats> {
        let bm = self.manifest(before)?;
        let am = self.manifest(after)?;
        if before.generation.checked_add(1) != Some(after.generation)
            || am.previous.as_deref() != Some(before.digest.as_str())
        {
            return Err("delta invalid lineage".into());
        }
        let old = bm
            .root
            .as_ref()
            .map(|r| self.read_root(r).map(|(c, _)| c))
            .transpose()?;
        let candidate = am
            .root
            .as_ref()
            .map(|r| self.read_root(r).map(|(c, _)| c))
            .transpose()?;
        let mut stats = DeltaStats::default();
        if let Some(c) = candidate {
            self.delta_walk(
                &c,
                old.as_ref(),
                after.generation,
                &mut BTreeMap::new(),
                &mut BTreeSet::new(),
                &mut stats,
            )?;
        }
        Ok(stats)
    }
}
#[test]
fn delta_verifies_changed_paths_and_rejects_historical_refs() {
    use std::sync::atomic::Ordering::Relaxed;
    let root = std::env::temp_dir().join(format!("un0-delta-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [81; 16], &[82; 32]).unwrap();
    let mut p = s.genesis().unwrap();
    for b in 0..128 {
        p = s
            .stage(
                &p,
                (b * 64..(b + 1) * 64)
                    .map(|n| Mutation::Put(format!("k/{n:05}"), format!("value{n}")))
                    .collect(),
            )
            .unwrap();
    }
    assert_eq!(s.verify_all(&p).unwrap(), 8192);
    let after = s
        .stage(&p, vec![Mutation::Put("k/00000".into(), "new".into())])
        .unwrap();
    let read_stats = || {
        (
            s.objects.objects_read.swap(0, Relaxed),
            s.objects.bytes_read.swap(0, Relaxed),
        )
    };
    read_stats();
    let start = std::time::Instant::now();
    let stats = s.verify_delta(&p, &after).unwrap();
    let delta_ms = start.elapsed().as_micros();
    let delta = read_stats();
    let start = std::time::Instant::now();
    assert_eq!(s.verify_all(&after).unwrap(), 8192);
    let full_ms = start.elapsed().as_micros();
    let full = read_stats();
    assert!(delta.0 < full.0 && delta.1 < full.1);
    println!(
        "D0S_DELTA_8192_PASS new_nodes={} reused_roots={} delta_objects={} full_objects={} delta_bytes={} full_bytes={} delta_us={} full_us={}",
        stats.new_nodes, stats.reused_roots, delta.0, full.0, delta.1, full.1, delta_ms, full_ms
    );
    assert!(s.verify_delta(&after, &p).is_err());
    // A historical root with valid crypto but a changed old value must not be accepted.
    let mut forged = s.manifest(&after).unwrap();
    forged.generation = after.generation + 1;
    forged.previous = Some(after.digest.clone());
    forged.root = s.manifest(&p).unwrap().root;
    let forged = s.stage_manifest(&forged).unwrap();
    assert!(s.verify_delta(&after, &forged).is_err());
    // Demonstrate precisely why delta verification alone cannot replace full scrub:
    // remove a descendant hidden under a reused internal node.
    let old = s.root(&p).unwrap().unwrap();
    let Node::Branch { children } = s.read(&old).unwrap() else {
        panic!("expected multi-level tree")
    };
    let unaffected = children.last().unwrap();
    assert!(unaffected.height > 0);
    let Node::Branch { children } = s.read(unaffected).unwrap() else {
        panic!("expected branch")
    };
    let hidden = &children[0].page;
    let path = s.objects.object(&hidden.digest).unwrap();
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(s.verify_delta(&p, &after).is_ok());
    assert!(s.verify_all(&after).is_err());
    fs::write(&path, bytes).unwrap();
    assert_eq!(s.verify_all(&after).unwrap(), 8192);
    // Changed root corruption is always rejected by delta and full.
    let changed = s.manifest(&after).unwrap().root.unwrap();
    let path = s.objects.object(&changed.digest).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(s.verify_delta(&p, &after).is_err());
    println!("D0S_DELTA_HISTORICAL_CORRUPTION_AND_SCRUB_BOUNDARY_PASS");
}
