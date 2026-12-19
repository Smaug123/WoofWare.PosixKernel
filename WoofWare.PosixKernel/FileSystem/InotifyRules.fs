namespace WoofWare.PosixKernel

/// When a Linux file (anything but a directory) that has no link left goes
/// for inotify: each watch on it queues `IN_DELETE_SELF`, if it asks for it,
/// then `IN_IGNORED`, and ends.
///
/// A name of a file stays with the file, after it is unlinked, for as long as
/// an open file description opened through that name lives: until nothing
/// references it, no descriptor and no call in flight. A name linked again
/// after an unlink is another name. So a file can keep several names, all
/// unlinked, each held by its own descriptions, and the two cases differ in
/// which of those names the file goes with.
///
/// Kernels of one version can differ in this: Ubuntu's 7.0.0-1020 and
/// 7.0.0-1024 builds are both built from 7.0.14's source.
[<RequireQualifiedAccess>]
type LinuxFileGoesForInotify =
    /// With any of its names: as a name goes while the file has no link left,
    /// though a description opened through another of its names still holds
    /// the file. A name goes when it is unlinked while no description holds
    /// it, or when the last description holding it, since unlinked, is
    /// released.
    /// Measured on Apple's `container` kernel, 6.18.5 for arm64, and on
    /// GitHub's runners' Azure kernel 7.0.0-1020, for x86-64 and arm64
    /// (`docs/plans/2026-10-11-inotify/inotify-self-probe.c` section N).
    | WithAnyName
    /// With the last of its names: once it has no link left, as the last
    /// name still held by a description goes, so as soon as no description
    /// holds the file. Linux's "fs: make sure to call fsnotify_inoderemove() only
    /// once when inode is dead", applied upstream in October 2026. Measured on
    /// GitHub's runners' Azure kernel 7.0.0-1024, for x86-64 and arm64, and
    /// AWS kernel 7.0.0-1021, for x86-64 (`inotify-self-probe.c` section N).
    | WithLastName
