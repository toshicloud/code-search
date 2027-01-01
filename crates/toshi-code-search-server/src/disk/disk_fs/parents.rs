//! Reuse common parent prefixes across neighboring verified content reads.
//! Check each edge relative to its live parent, never by following a path.
use super::*;
use std::cell::RefCell;

const MAX_DEPTH: usize = 16;

struct Folder {
    name: CString,
    fd: OwnedFd,
    dev: libc::dev_t,
    ino: libc::ino_t,
}

thread_local! {
    static PARENTS: RefCell<Vec<Folder>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn clear() {
    PARENTS.with_borrow_mut(Vec::clear);
}

pub(super) fn open(root: &OwnedFd, parents: &[&OsStr], leaf: &OsStr) -> Option<OwnedFd> {
    PARENTS.with_borrow_mut(|cache| {
        let mut matched = 0;
        for (i, (cached, part)) in cache.iter().zip(parents).enumerate() {
            if cached.name.as_bytes() != part.as_encoded_bytes() {
                break;
            }
            let at = if i == 0 { root } else { &cache[i - 1].fd };
            let st = crate::disk::git_index::fstatat_nofollow(at, &cached.name).ok()?;
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return None;
            }
            if st.st_dev != cached.dev || st.st_ino != cached.ino {
                break;
            }
            matched += 1;
        }
        cache.truncate(matched);
        let mut extra = None;
        for part in &parents[matched..] {
            let at = extra
                .as_ref()
                .or_else(|| cache.last().map(|p| &p.fd))
                .unwrap_or(root);
            let fd = open_at(at.as_raw_fd(), part, OPEN_FOLDER).ok()?;
            if cache.len() < MAX_DEPTH {
                let st = fstat_fd(&fd).ok()?;
                cache.push(Folder {
                    name: CString::new(part.as_encoded_bytes()).ok()?,
                    fd,
                    dev: st.st_dev,
                    ino: st.st_ino,
                });
            } else {
                extra = Some(fd);
            }
        }
        let at = extra
            .as_ref()
            .or_else(|| cache.last().map(|p| &p.fd))
            .unwrap_or(root);
        open_at(at.as_raw_fd(), leaf, OPEN_FILE).ok()
    })
}
