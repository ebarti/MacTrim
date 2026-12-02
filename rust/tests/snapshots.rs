use mactrim_rs::{
    model::*,
    scan, session,
    snapshots::{Capture, Snapshots},
    store::{self, Generation},
};
use std::{fs, path::PathBuf, sync::atomic::AtomicBool};

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let root = base.join("files");
    fs::create_dir(&root).unwrap();
    (temp, root, base.join("state"))
}
fn save(store: &mut Snapshots, root: &std::path::Path) -> (mactrim_rs::snapshots::Snapshot, Index) {
    let capture = Capture::begin(root).unwrap();
    let index = scan::full(root, &[], &AtomicBool::new(false), None).unwrap();
    let saved = store
        .save(&index, &capture, &AtomicBool::new(false))
        .unwrap();
    (saved, index)
}

#[test]
fn each_full_scan_is_distinct_and_compares_changes_without_any_notifications() {
    let (_temp, root, state) = fixture();
    fs::create_dir(root.join("a")).unwrap();
    fs::create_dir(root.join("stable")).unwrap();
    fs::write(root.join("a/data"), vec![1; 4096]).unwrap();
    fs::write(root.join("stable/data"), vec![2; 8192]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (first, _) = save(&mut store, &root);
    fs::write(root.join("a/data"), vec![3; 65536]).unwrap();
    let (second, index) = save(&mut store, &root);
    let (third, _) = save(&mut store, &root);
    assert_eq!(index.reused, 0);
    assert!(index.visited >= 5);
    assert!(first.id < second.id && second.id < third.id);
    assert_eq!(store.list(Some(&root)).unwrap().len(), 3);
    let comparison = store.compare(&root, &first, &second).unwrap();
    let change = comparison
        .changes
        .iter()
        .find(|c| c.path == root.join("a"))
        .unwrap();
    assert_eq!(
        change.after.as_ref().unwrap().logical - change.before.as_ref().unwrap().logical,
        61440
    );
    assert!(change.growth().is_some());
    assert!(
        !comparison
            .changes
            .iter()
            .any(|c| c.path == root.join("stable"))
    );
    assert!(
        store
            .compare(&root, &second, &third)
            .unwrap()
            .changes
            .is_empty()
    );
    drop(store);
    let store = Snapshots::read_only(&state).unwrap().unwrap();
    assert_eq!(
        store.load(&store.get(first.id).unwrap()).unwrap().nodes[&root.join("a")].logical,
        change.before.as_ref().unwrap().logical
    );
    assert_eq!(
        store.load(&store.get(second.id).unwrap()).unwrap().nodes,
        index.nodes
    );
}

#[test]
fn complete_scans_skip_dependency_trees_and_retain_deep_directory_details() {
    let (_temp, root, state) = fixture();
    let project = root.join("workspace/project");
    let deep = project
        .join("node_modules_backup")
        .join((0..18).map(|n| format!("depth-{n}")).collect::<PathBuf>());
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("venv"), vec![1; 65536]).unwrap();
    let dependency_names = [
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "__pypackages__",
    ];
    for name in dependency_names {
        let nested = project.join(name).join("package");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("payload"), vec![2; 1048576]).unwrap();
    }
    let mut store = Snapshots::open(&state).unwrap();
    let (saved, index) = save(&mut store, &root);
    for name in dependency_names {
        let path = project.join(name);
        let skipped = &index.nodes[&path];
        assert_eq!(skipped.status_name(), "SKIPPED", "{name}");
        assert_eq!(
            (skipped.logical, skipped.allocated, skipped.entries),
            (0, 0, 0)
        );
        assert!(!index.nodes.contains_key(&path.join("package")));
    }
    assert_eq!(index.visited, index.nodes.len() as u64 + 1);
    assert_eq!(index.nodes[&deep].status_name(), "MEASURED");
    assert!(index.nodes[&deep].logical >= 65536);
    assert!(saved.logical < 1048576);
    assert!(saved.allocated < 1048576);
    assert_eq!(saved.coverage_name(), "MEASURED");
    assert_eq!(store.load(&saved).unwrap().nodes, index.nodes);
}

#[test]
fn earlier_snapshots_stay_readable_without_comparing_different_dependency_scopes() {
    let (_temp, root, state) = fixture();
    let data = root.join("data");
    fs::write(&data, vec![1; 8192]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (first, original_index) = save(&mut store, &root);
    drop(store);

    // Reproduce a catalog entry written before dependency exclusions existed.
    let mut old = serde_json::to_value(&first).unwrap();
    old.as_object_mut().unwrap().remove("excludes_dependencies");
    let db = rusqlite::Connection::open(state.join("scans.sqlite3")).unwrap();
    db.execute(
        "UPDATE snapshots SET data=? WHERE id=?",
        rusqlite::params![old.to_string(), i64::try_from(first.id).unwrap()],
    )
    .unwrap();
    drop(db);

    fs::write(&data, vec![2; 65536]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let first = store.get(first.id).unwrap();
    let (second, _) = save(&mut store, &root);
    assert!(!first.excludes_dependencies && second.excludes_dependencies);
    assert_eq!(store.load(&first).unwrap().nodes, original_index.nodes);
    assert_ne!(first.logical, second.logical);
    let reply = session::history(&state, &root, Some(first.id), Some(second.id), 0, 100).unwrap();
    assert_eq!(reply.same_filesystem, Some(true));
    assert!(reply.history.is_empty());
    assert!(reply.message.contains("different dependency exclusions"));
    assert_eq!(reply.capacity_history.len(), 2);
}

#[test]
fn additions_and_deletions_are_quantified_only_when_their_parent_was_measured() {
    let (_temp, root, state) = fixture();
    fs::create_dir(root.join("removed")).unwrap();
    fs::write(root.join("removed/data"), vec![1; 8192]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (a, _) = save(&mut store, &root);
    fs::remove_dir_all(root.join("removed")).unwrap();
    fs::create_dir(root.join("added")).unwrap();
    fs::write(root.join("added/data"), vec![2; 16384]).unwrap();
    let (b, _) = save(&mut store, &root);
    let comparison = store.compare(&root, &a, &b).unwrap();
    assert!(
        comparison
            .changes
            .iter()
            .find(|c| c.path == root.join("removed"))
            .unwrap()
            .growth()
            .unwrap()
            < 0
    );
    assert!(
        comparison
            .changes
            .iter()
            .find(|c| c.path == root.join("added"))
            .unwrap()
            .growth()
            .unwrap()
            > 0
    );
    let mut before = Index::new(root.clone());
    before.insert(
        root.clone(),
        Node {
            status: 3,
            ..Node::default()
        },
    );
    let after = store.load(&b).unwrap();
    assert!(
        mactrim_rs::snapshots::differences(&before, &after, b.finished, true)
            .iter()
            .find(|c| c.path == root.join("added"))
            .unwrap()
            .growth()
            .is_none()
    );
}

#[test]
fn interrupted_or_replaced_candidates_do_not_replace_completed_scans() {
    let (_temp, root, state) = fixture();
    fs::write(root.join("data"), vec![1; 4096]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (saved, index) = save(&mut store, &root);
    let capture = Capture::begin(&root).unwrap();
    let failure = store
        .save(&index, &capture, &AtomicBool::new(true))
        .unwrap_err();
    assert!(failure.is::<scan::Cancelled>());
    fs::rename(&root, root.with_file_name("old-root")).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(
        store
            .save(&index, &capture, &AtomicBool::new(false))
            .is_err()
    );
    assert_eq!(store.list(Some(&root)).unwrap().len(), 1);
    assert_eq!(store.load(&saved).unwrap().nodes, index.nodes);
}

#[test]
fn filesystem_replacement_keeps_values_but_marks_growth_unknown() {
    let (_temp, root, state) = fixture();
    fs::write(root.join("data"), vec![1; 4096]).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (first, _) = save(&mut store, &root);
    fs::write(root.join("data"), vec![2; 32768]).unwrap();
    let (mut second, _) = save(&mut store, &root);
    second.identity.inode += 1;
    let comparison = store.compare(&root, &first, &second).unwrap();
    assert!(!comparison.same_filesystem);
    assert!(!comparison.changes.is_empty());
    assert!(comparison.changes.iter().all(|c| c.growth().is_none()));
}

#[test]
fn hardlinks_are_counted_once_with_stable_attribution_between_full_scans() {
    let (_temp, root, state) = fixture();
    fs::create_dir(root.join("a")).unwrap();
    fs::create_dir(root.join("b")).unwrap();
    fs::write(root.join("a/shared"), vec![1; 65536]).unwrap();
    fs::hard_link(root.join("a/shared"), root.join("b/shared")).unwrap();
    let mut store = Snapshots::open(&state).unwrap();
    let (first, _) = save(&mut store, &root);
    let (second, index) = save(&mut store, &root);
    assert!(index.root_node().unwrap().logical < 131072);
    assert!(
        store
            .compare(&root, &first, &second)
            .unwrap()
            .changes
            .is_empty()
    );
    fs::write(root.join("b/shared"), vec![2; 131072]).unwrap();
    let (third, index) = save(&mut store, &root);
    assert!(index.root_node().unwrap().logical < 262144);
    assert!(
        store
            .compare(&root, &second, &third)
            .unwrap()
            .changes
            .iter()
            .find(|c| c.path == root)
            .unwrap()
            .growth()
            .unwrap()
            > 0
    );
}

#[test]
fn legacy_saved_tree_is_imported_once_and_original_files_are_preserved() {
    let (_temp, root, state) = fixture();
    fs::write(root.join("data"), vec![1; 4096]).unwrap();
    let index = scan::full(&root, &[], &AtomicBool::new(false), None).unwrap();
    store::prepare_private(&state).unwrap();
    store::private_file(&state.join("service.sqlite3"), true).unwrap();
    let db = rusqlite::Connection::open(state.join("service.sqlite3")).unwrap();
    db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT); CREATE TABLE tree_deltas(base TEXT,ordinal INTEGER,digest TEXT,compressed BLOB);").unwrap();
    let generation = Generation::write(&state, &index).unwrap();
    db.execute(
        "INSERT INTO meta VALUES('generation',?)",
        [serde_json::to_string(&generation).unwrap()],
    )
    .unwrap();
    drop(db);
    let store = Snapshots::open(&state).unwrap();
    let imported = store.latest(&root).unwrap().unwrap();
    assert!(imported.imported);
    assert_eq!(store.load(&imported).unwrap().nodes, index.nodes);
    assert!(state.join("service.sqlite3").is_file());
    assert!(state.join(&generation.name).is_file());
    drop(store);
    assert_eq!(
        Snapshots::open(&state)
            .unwrap()
            .list(Some(&root))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn comparisons_reject_mixed_roots_and_empty_catalogs_are_readable() {
    let (_temp, root, state) = fixture();
    let mut store = Snapshots::open(&state).unwrap();
    assert!(store.endpoints(&root, None, None).unwrap().is_none());
    let (a, _) = save(&mut store, &root);
    let other = root.with_file_name("other");
    fs::create_dir(&other).unwrap();
    let (b, _) = save(&mut store, &other);
    assert!(store.endpoints(&root, Some(a.id), Some(b.id)).is_err());
    assert!(store.endpoints(&other, None, None).unwrap().is_none());
}
