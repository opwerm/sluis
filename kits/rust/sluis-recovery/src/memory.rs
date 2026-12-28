//! The memory that this process can still get, as far as Linux says so simply.

use std::path::Path;

/// The least of what the machine has available and of the limits of the process's cgroup and the groups above it, in octets. `None`
/// when none of them can be read.
pub(crate) fn available() -> Option<u64> {
    below(Path::new("/"))
}

/// [`available`], with the files below another root.
fn below(root: &Path) -> Option<u64> {
    let read = |path: &Path| std::fs::read_to_string(path).ok();

    let machine = read(&root.join("proc/meminfo")).and_then(|text| {
        let kib = text
            .lines()
            .find_map(|l| l.strip_prefix("MemAvailable:")?.strip_suffix("kB"))?;
        kib.trim().parse::<u64>().ok()?.checked_mul(1024)
    });

    // cgroup v2 only. A group without a limit says `max`, which is no number, and the first group has no such file.
    let groups = root.join("sys/fs/cgroup");
    let own = read(&root.join("proc/self/cgroup")).and_then(|text| {
        let path = text.lines().find_map(|l| l.strip_prefix("0::/"))?;
        Some(groups.join(path))
    });
    let limits = own
        .iter()
        .flat_map(|dir| dir.ancestors())
        .take_while(|dir| dir.starts_with(&groups))
        .filter_map(|dir| read(&dir.join("memory.max"))?.trim().parse().ok());

    machine.into_iter().chain(limits).min()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn with(files: &[(&str, &str)]) -> Option<u64> {
        let root = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        below(root.path())
    }

    #[test]
    fn the_least_of_the_machine_and_the_cgroups_counts() {
        let machine = (
            "proc/meminfo",
            "MemTotal:  8388608 kB\nMemFree:  1024 kB\nMemAvailable:    1048576 kB\n",
        );
        let own = ("proc/self/cgroup", "0::/system.slice/one.service\n");
        let limit = |path, text| (path, text);
        let (outer, inner) = (
            "sys/fs/cgroup/system.slice/memory.max",
            "sys/fs/cgroup/system.slice/one.service/memory.max",
        );

        assert_eq!(with(&[machine]), Some(1024 * MIB));
        assert_eq!(with(&[machine, own]), Some(1024 * MIB));
        let none = [machine, own, limit(outer, "max\n"), limit(inner, "max\n")];
        assert_eq!(with(&none), Some(1024 * MIB));
        let of_its_own = [machine, own, limit(inner, "134217728\n")];
        assert_eq!(with(&of_its_own), Some(128 * MIB));
        let above = [
            machine,
            own,
            limit(outer, "67108864\n"),
            limit(inner, "134217728\n"),
        ];
        assert_eq!(with(&above), Some(64 * MIB));
        // In a container the group of the process is the first one that it sees.
        let container = [
            machine,
            ("proc/self/cgroup", "0::/\n"),
            limit("sys/fs/cgroup/memory.max", "134217728\n"),
        ];
        assert_eq!(with(&container), Some(128 * MIB));
    }

    #[test]
    fn what_cannot_be_read_is_not_a_limit() {
        assert_eq!(with(&[]), None);
        assert_eq!(with(&[("proc/meminfo", "MemTotal: 1 kB\n")]), None);
        assert_eq!(with(&[("proc/meminfo", "MemAvailable: many kB\n")]), None);
        // cgroup v1.
        let old = [("proc/self/cgroup", "4:memory:/one\n")];
        assert_eq!(with(&old), None);
    }

    #[test]
    fn this_machine_says_what_it_has() {
        assert!(available().is_some_and(|octets| octets > MIB));
    }
}
