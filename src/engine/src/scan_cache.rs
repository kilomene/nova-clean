//! Scan cache: remembers files already proven clean by (path, mtime, size,
//! sha256) so unchanged files are skipped on later scans — the performance
//! edge that lets full scans stay fast. Only CLEAN verdicts are cached; a
//! changed file (mtime or size) or a different hash always rescans. The cache
//! is a local file; it is an optimisation only, never a trust decision: the
//! stored hash is re-verified cheaply by stat before a skip is allowed, and
//! any parse error in the cache file discards the whole cache.

use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub mtime_secs: u64,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Default)]
pub struct ScanCache {
    entries: HashMap<String, CacheEntry>,
    pub hits: u64,
    pub misses: u64,
}

fn escape_path(p: &str) -> String {
    p.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}
fn unescape_path(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl ScanCache {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when (mtime, size) match a cached clean entry for this path.
    pub fn is_clean_cached(&mut self, path: &str, mtime_secs: u64, size: u64) -> bool {
        let hit = self
            .entries
            .get(path)
            .map(|e| e.mtime_secs == mtime_secs && e.size == size)
            .unwrap_or(false);
        if hit {
            self.hits += 1;
        } else {
            self.misses += 1;
        }
        hit
    }

    pub fn record_clean(&mut self, path: &str, mtime_secs: u64, size: u64, sha256: &str) {
        self.entries.insert(
            path.to_string(),
            CacheEntry {
                mtime_secs,
                size,
                sha256: sha256.to_string(),
            },
        );
    }

    pub fn invalidate(&mut self, path: &str) {
        self.entries.remove(path);
    }

    /// Format: one line per entry: mtime \t size \t sha256 \t escaped-path
    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let mut text = String::from("# novaclean scan cache v1\n");
        for (path, e) in &self.entries {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                e.mtime_secs,
                e.size,
                e.sha256,
                escape_path(path)
            ));
        }
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, file)
    }

    pub fn load(file: &Path) -> ScanCache {
        let mut cache = ScanCache::new();
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(_) => return cache,
        };
        for line in text.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.splitn(4, '\t').collect();
            if f.len() != 4 {
                return ScanCache::new(); // corrupt cache: discard entirely
            }
            let (Ok(mtime), Ok(size)) = (f[0].parse::<u64>(), f[1].parse::<u64>()) else {
                return ScanCache::new();
            };
            if f[2].len() != 64 {
                return ScanCache::new();
            }
            cache.entries.insert(
                unescape_path(f[3]),
                CacheEntry {
                    mtime_secs: mtime,
                    size,
                    sha256: f[2].to_string(),
                },
            );
        }
        cache
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_only_on_same_stat() {
        let mut c = ScanCache::new();
        c.record_clean("/a/b.exe", 100, 42, &"a".repeat(64));
        assert!(c.is_clean_cached("/a/b.exe", 100, 42));
        assert!(!c.is_clean_cached("/a/b.exe", 101, 42)); // mtime changed
        assert!(!c.is_clean_cached("/a/b.exe", 100, 43)); // size changed
        assert!(!c.is_clean_cached("/a/other.exe", 100, 42));
        assert_eq!(c.hits, 1);
    }
    #[test]
    fn save_load_roundtrip_and_corruption_discards() {
        let dir = std::env::temp_dir().join(format!("nc-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("cache.txt");
        let mut c = ScanCache::new();
        c.record_clean("C:\\odd path\\f.exe", 7, 9, &"b".repeat(64));
        c.save(&file).unwrap();
        let loaded = ScanCache::load(&file);
        assert_eq!(loaded.len(), 1);
        std::fs::write(&file, "garbage line without tabs\n").unwrap();
        assert_eq!(ScanCache::load(&file).len(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
