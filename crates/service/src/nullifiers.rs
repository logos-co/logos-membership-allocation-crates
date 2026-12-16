use std::collections::HashSet;

#[derive(Default)]
pub struct NullifierStore {
    spent: HashSet<String>,
    path: Option<String>,
}

impl NullifierStore {
    pub fn open(&mut self, path: &str) -> Result<(), String> {
        self.spent.extend(load_nullifiers(path)?);
        if self.path.as_deref().is_some_and(|p| p != path) {
            append_missing(path, &self.spent)?;
        }
        if self.path.as_deref() != Some(path) {
            self.path = Some(path.to_owned());
        }
        Ok(())
    }

    fn file(&self) -> &str {
        self.path.as_deref().unwrap_or("")
    }

    pub fn is_spent(&self, nul: &str) -> bool {
        self.spent.contains(nul)
    }

    pub fn suffix_of(&self, prefix: &str) -> Option<&str> {
        self.spent.iter().find_map(|k| k.strip_prefix(prefix))
    }

    pub fn reserve(&mut self, nul: &str) -> Result<bool, String> {
        if self.spent.contains(nul) {
            return Ok(false);
        }
        append_nullifier(self.file(), nul)?;
        self.spent.insert(nul.to_owned());
        Ok(true)
    }

    pub fn release(&mut self, nul: &str) -> Result<(), String> {
        self.spent.remove(nul);
        remove_nullifier(self.file(), nul)
    }
}

pub fn load_nullifiers(path: &str) -> Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    if path.is_empty() {
        return Ok(set);
    }
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(set),
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    for line in contents.lines() {
        let n = line.trim().to_lowercase();
        if !n.is_empty() {
            set.insert(n);
        }
    }
    Ok(set)
}

fn append_missing(path: &str, nullifiers: &HashSet<String>) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    let present = load_nullifiers(path)?;
    let mut missing: Vec<&str> = nullifiers
        .iter()
        .map(String::as_str)
        .filter(|n| !present.contains(*n))
        .collect();
    missing.sort();
    for n in missing {
        append_nullifier(path, n)?;
    }
    Ok(())
}

fn finish_atomic_write(
    mut f: std::fs::File,
    data: &[u8],
    tmp: &std::path::Path,
    target: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, target)
}

fn write_atomic(path: &str, data: &[u8]) -> Result<(), String> {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let target = Path::new(path);
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("nullifiers");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("write {path}: {e}"))?;
    if let Err(e) = finish_atomic_write(f, data, &tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write {path}: {e}"));
    }
    Ok(())
}

fn remove_nullifier(path: &str, nullifier_hex: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    let kept: Vec<&str> = contents
        .lines()
        .filter(|line| line.trim().to_lowercase() != nullifier_hex)
        .collect();
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    write_atomic(path, out.as_bytes())
}

fn append_nullifier(path: &str, nullifier_hex: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    writeln!(f, "{nullifier_hex}").map_err(|e| format!("write {path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let p = std::env::temp_dir().join(format!("paymaster-nul-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_file(&p);
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn append_then_load_round_trips() {
        let path = tmp("roundtrip");
        append_nullifier(&path, "keycard-attestation:aa11").unwrap();
        append_nullifier(&path, "eth-allowlist:0xdead").unwrap();
        let set = load_nullifiers(&path).unwrap();
        assert!(set.contains("keycard-attestation:aa11"));
        assert!(set.contains("eth-allowlist:0xdead"));
        assert_eq!(set.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_normalizes_case_and_whitespace() {
        let path = tmp("normalize");
        std::fs::write(&path, "  KEYCARD-ATTESTATION:AA11 \n\n").unwrap();
        let set = load_nullifiers(&path).unwrap();
        assert!(set.contains("keycard-attestation:aa11"));
        assert_eq!(set.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn empty_path_is_a_no_op_store() {
        append_nullifier("", "x").unwrap();
        remove_nullifier("", "x").unwrap();
        assert!(load_nullifiers("").unwrap().is_empty());
    }

    #[test]
    fn a_new_store_file_inherits_what_the_old_one_spent() {
        let old = tmp("inherit-old");
        let new = tmp("inherit-new");
        append_nullifier(&old, "d:peer-any:aa").unwrap();
        append_nullifier(&old, "d:peer-any:bb").unwrap();
        append_nullifier(&new, "d:peer-any:bb").unwrap();
        append_missing(&new, &load_nullifiers(&old).unwrap()).unwrap();
        let set = load_nullifiers(&new).unwrap();
        assert_eq!(set.len(), 2, "{set:?}");
        assert_eq!(
            std::fs::read_to_string(&new).unwrap().matches("bb").count(),
            1,
            "no duplicate line"
        );
        append_missing("", &set).unwrap();
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn a_released_reservation_leaves_the_others_in_place() {
        let path = tmp("release");
        append_nullifier(&path, "d:peer-any:aa").unwrap();
        append_nullifier(&path, "d:peer-any:bb").unwrap();
        append_nullifier(&path, "m:peer-any:aa").unwrap();
        remove_nullifier(&path, "d:peer-any:bb").unwrap();
        let set = load_nullifiers(&path).unwrap();
        assert_eq!(set.len(), 2, "{set:?}");
        assert!(set.contains("d:peer-any:aa") && set.contains("m:peer-any:aa"));
        remove_nullifier(&path, "nope").unwrap();
        assert_eq!(load_nullifiers(&path).unwrap().len(), 2);
        remove_nullifier(&path, "d:peer-any:aa").unwrap();
        remove_nullifier(&path, "m:peer-any:aa").unwrap();
        assert!(load_nullifiers(&path).unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unreadable_store_is_an_error_not_an_empty_set() {
        let path = tmp("unreadable");
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        let err = load_nullifiers(&path).unwrap_err();
        assert!(err.starts_with("read "), "got {err}");
        assert!(append_nullifier(&path, "d:peer-any:aa").is_err());
        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn an_append_that_cannot_reach_disk_is_an_error() {
        let path = format!("{}/missing-dir/store", tmp("no-parent"));
        let err = append_nullifier(&path, "d:peer-any:aa").unwrap_err();
        assert!(err.starts_with("open "), "got {err}");
    }

    #[test]
    fn a_store_reserves_and_releases_in_the_file_serve_named_last() {
        let (old, new) = (tmp("store-old"), tmp("store-new"));
        let mut store = NullifierStore::default();
        store.open(&old).unwrap();
        assert!(store.reserve("d:t:aa").unwrap());
        assert!(!store.reserve("d:t:aa").unwrap(), "already spent");
        store.open(&new).unwrap();
        assert!(store.reserve("d:t:bb").unwrap());
        let (o, n) = (
            load_nullifiers(&old).unwrap(),
            load_nullifiers(&new).unwrap(),
        );
        assert!(o.contains("d:t:aa") && !o.contains("d:t:bb"), "{o:?}");
        assert!(n.contains("d:t:aa") && n.contains("d:t:bb"), "{n:?}");
        store.release("d:t:aa").unwrap();
        assert!(!store.is_spent("d:t:aa"));
        assert!(!load_nullifiers(&new).unwrap().contains("d:t:aa"));
        assert!(
            load_nullifiers(&old).unwrap().contains("d:t:aa"),
            "a file serve no longer names is left alone"
        );
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&new);

        let mut store = NullifierStore::default();
        store
            .open(&format!("{}/missing-dir/store", tmp("store-no-parent")))
            .unwrap();
        let err = store.reserve("d:t:aa").unwrap_err();
        assert!(err.starts_with("open "), "got {err}");
        assert!(!store.is_spent("d:t:aa"));
    }

    #[test]
    fn a_release_and_a_serve_merge_cannot_resurrect_a_line() {
        let path = tmp("release-merge");
        let nul = "d:t:cc";
        let mut store = NullifierStore::default();
        store.open(&path).unwrap();

        assert!(store.reserve(nul).unwrap());
        store.open(&path).unwrap();
        store.release(nul).unwrap();
        assert!(!store.is_spent(nul));
        assert!(!load_nullifiers(&path).unwrap().contains(nul));

        assert!(store.reserve(nul).unwrap());
        store.release(nul).unwrap();
        store.open(&path).unwrap();
        assert!(!store.is_spent(nul));
        assert!(!load_nullifiers(&path).unwrap().contains(nul));
        let _ = std::fs::remove_file(&path);
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "paymaster-nul-dir-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dir_entries(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn write_atomic_cleans_up_temp_file_on_rename_error() {
        let dir = tmp_dir("atomic-err");
        let target_dir = dir.join("store");
        std::fs::create_dir(&target_dir).unwrap();
        let err = write_atomic(target_dir.to_str().unwrap(), b"d:t:aa\n").unwrap_err();
        assert!(err.starts_with("write "), "got {err}");
        assert_eq!(dir_entries(&dir), ["store"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_reserve_release_preserves_remaining_and_leaves_no_temp_files() {
        let dir = tmp_dir("repeat-cycles");
        let file = dir.join("nullifiers.txt");
        let path = file.to_str().unwrap();

        let mut store = NullifierStore::default();
        store.open(path).unwrap();

        // Releasing before any reserve is a clean no-op even when the file does not exist yet.
        store.release("d:t:missing").unwrap();
        assert!(dir_entries(&dir).is_empty());

        for round in 0..20u32 {
            let keep = format!("d:t:keep-{round}");
            let drop_k = format!("d:t:drop-{round}");
            assert!(store.reserve(&keep).unwrap());
            assert!(store.reserve(&drop_k).unwrap());
            store.release(&drop_k).unwrap();
            assert_eq!(dir_entries(&dir), ["nullifiers.txt"]);
            assert!(store.is_spent(&keep));
            assert!(!store.is_spent(&drop_k));
        }

        let persisted = load_nullifiers(path).unwrap();
        assert_eq!(persisted.len(), 20);
        for round in 0..20u32 {
            assert!(persisted.contains(&format!("d:t:keep-{round}")));
            assert!(!persisted.contains(&format!("d:t:drop-{round}")));
        }
        assert_eq!(dir_entries(&dir), ["nullifiers.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arbitrary_reserve_release_reopen_sequences_match_model_and_leave_no_temp_files() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

        #[derive(Clone, Debug)]
        enum Op {
            Reserve(usize),
            Release(usize),
            ReopenFresh,
            SwitchFile,
        }

        const KEYS: [&str; 8] = [
            "s:t:aa",
            "s:t:aa#1",
            "s:t:aa@alice",
            "s:t:bb",
            "s:t:bb@bob",
            "s:t:cc",
            "s:t:dd",
            "s:t:ee",
        ];

        let op_strategy = prop_oneof![
            4 => (0..KEYS.len()).prop_map(Op::Reserve),
            4 => (0..KEYS.len()).prop_map(Op::Release),
            1 => Just(Op::ReopenFresh),
            1 => Just(Op::SwitchFile),
        ];
        let ops_strategy = prop::collection::vec(op_strategy, 1..=25);

        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 64,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );

        runner
            .run(&ops_strategy, |ops| {
                let dir = tmp_dir("prop-nullifiers");
                let mut file_idx = 0usize;
                let mut active = dir.join(format!("store-{file_idx}.txt"));
                let mut store = NullifierStore::default();
                store.open(active.to_str().unwrap()).unwrap();
                let mut model = HashSet::new();

                for op in ops {
                    match op {
                        Op::Reserve(idx) => {
                            let k = KEYS[idx];
                            let got = store.reserve(k).unwrap();
                            let want = model.insert(k.to_owned());
                            prop_assert_eq!(got, want);
                            prop_assert!(store.is_spent(k));
                        }
                        Op::Release(idx) => {
                            let k = KEYS[idx];
                            model.remove(k);
                            store.release(k).unwrap();
                            prop_assert!(!store.is_spent(k));
                            for entry in dir_entries(&dir) {
                                prop_assert!(
                                    !entry.contains(".tmp."),
                                    "stray temp file left behind: {}",
                                    entry
                                );
                            }
                        }
                        Op::ReopenFresh => {
                            let mut reopened = NullifierStore::default();
                            reopened.open(active.to_str().unwrap()).unwrap();
                            store = reopened;
                            for k in KEYS {
                                prop_assert_eq!(store.is_spent(k), model.contains(k));
                            }
                        }
                        Op::SwitchFile => {
                            file_idx += 1;
                            active = dir.join(format!("store-{file_idx}.txt"));
                            store.open(active.to_str().unwrap()).unwrap();
                            let on_disk = load_nullifiers(active.to_str().unwrap()).unwrap();
                            prop_assert_eq!(&on_disk, &model);
                        }
                    }
                }

                let persisted = load_nullifiers(active.to_str().unwrap()).unwrap();
                prop_assert_eq!(&persisted, &model);
                for k in KEYS {
                    prop_assert_eq!(store.is_spent(k), model.contains(k));
                }
                for entry in dir_entries(&dir) {
                    prop_assert!(
                        !entry.contains(".tmp."),
                        "stray temp file left behind: {}",
                        entry
                    );
                }
                let _ = std::fs::remove_dir_all(&dir);
                Ok(())
            })
            .unwrap();
    }
}
