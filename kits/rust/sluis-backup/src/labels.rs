//! The names that bind an archive to the program that wrote it. They go into the first line and into every key derivation, so an
//! archive opens only under the labels it was written with. Everything else of the format knows no program: sluis's own labels are
//! in [`crate::sluis`].

/// The names of one program's archives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Labels {
    /// The name of the format: the first line of an archive is `<format>/v1`, and the keys of the header and of the chunks are
    /// derived under `<format>/v1 header` and `<format>/v1 payload`.
    pub format: &'static str,
    /// The first label of the key derivation of a wrap.
    pub wrap: &'static str,
    /// The key purpose of an archive key, which its wrap is bound to.
    pub purpose: &'static str,
}
