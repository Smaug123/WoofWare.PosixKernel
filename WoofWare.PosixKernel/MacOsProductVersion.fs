namespace WoofWare.PosixKernel

/// A macOS product version, as `sw_vers -productVersion`, the
/// `kern.osproductversion` sysctl and Foundation's
/// `-[NSProcessInfo operatingSystemVersion]` report it: 27.2.1 is major 27,
/// minor 2, patch 1, and 27.0 is 27.0.0.
///
/// This is the version of the macOS release installed on a machine, not the
/// Darwin kernel's (`DarwinKernelVersion`), and the one does not determine the
/// other: a security update moves the product version without the kernel
/// (`docs/probes/macos-product-version` measured macOS 27.2.1 on Darwin 27.2.0,
/// and the probe outputs under `docs/plans` record both macOS 27.0 and 27.0.1
/// on Darwin 27.0.0). Linux has no product version.
///
/// Ordered by `MajorVersion`, then `MinorVersion`, then `PatchVersion`, which is
/// the order of the fields, so the structural comparison F# derives is the
/// version order.
type MacOsProductVersion =
    {
        /// 27 in 27.2.1: `NSOperatingSystemVersion.majorVersion`.
        MajorVersion : uint32
        /// 2 in 27.2.1: `NSOperatingSystemVersion.minorVersion`.
        MinorVersion : uint32
        /// 1 in 27.2.1, and 0 in 27.0: `NSOperatingSystemVersion.patchVersion`.
        PatchVersion : uint32
    }

    override this.ToString () : string =
        $"%d{this.MajorVersion}.%d{this.MinorVersion}.%d{this.PatchVersion}"

/// Why `UnixSystem.macOsProductVersion` will not say which macOS release a
/// Darwin machine runs.
[<RequireQualifiedAccess>]
type internal MacOsProductVersionReadRefusal =
    /// The machine runs Darwin `kernel`, for which this library knows no macOS
    /// release to default to, and the client chose none
    /// (`UnixBootImage.withMacOsProductVersion`). Every real Darwin machine
    /// runs some release, so answering none would be wrong. Unmodelled.
    | Unconfigured of kernel : DarwinKernelVersion

[<RequireQualifiedAccess>]
module internal MacOsProductVersionReadRefusal =
    /// What this library knows about why it will not answer.
    let describe (refusal : MacOsProductVersionReadRefusal) : string =
        match refusal with
        | MacOsProductVersionReadRefusal.Unconfigured kernel ->
            $"the machine runs Darwin %O{kernel}, for which no macOS release is known to default to, and none was configured with UnixBootImage.withMacOsProductVersion."

    /// Which exception a public entry point raises this refusal as.
    let kind (refusal : MacOsProductVersionReadRefusal) : RefusalKind =
        match refusal with
        | MacOsProductVersionReadRefusal.Unconfigured _ -> RefusalKind.Unmodelled

[<RequireQualifiedAccess>]
module MacOsProductVersion =
    /// The product version a machine on `platform` reports unless the client
    /// chooses another: macOS 27.0 on a Darwin 27.0.0 kernel, a pairing a
    /// machine was measured running, and none on any other Darwin kernel or on
    /// Linux.
    let defaultFor (platform : SimulatedUnixPlatform) : MacOsProductVersion option =
        match SimulatedUnixPlatform.kernel platform with
        | SimulatedUnixKernel.Darwin {
                                         VersionMajor = 27u
                                         VersionMinor = 0u
                                         VersionRevision = 0u
                                     } ->
            Some
                {
                    MajorVersion = 27u
                    MinorVersion = 0u
                    PatchVersion = 0u
                }
        | SimulatedUnixKernel.Darwin _
        | SimulatedUnixKernel.Linux _ -> None
