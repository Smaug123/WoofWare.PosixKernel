namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// Booting a machine whose first process a test describes, for a test that
/// means every value it passes to be admitted: a refusal fails the test, named
/// by the refusal's own `describe`.
[<RequireQualifiedAccess>]
module internal Launched =

    /// A process launched with `streams`, its leader `leader`
    /// on `cpu`.
    let launch<'Thread when 'Thread : comparison>
        (streams : Map<int, LaunchDescriptor>)
        (leader : 'Thread)
        (cpu : CpuId)
        : ProcessLaunch<'Thread>
        =
        ProcessLaunch.tryCreate streams leader cpu
        |> Configured.expectOk LaunchTableRefusal.describe

    /// `image` booted with a first process launched with `streams`, its leader
    /// `leader` on `cpu`, as `configure` configures the launch, for a client
    /// that names its threads, handlers and addresses with any types.
    let bootAnyWith<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (configure : ProcessLaunch<'Thread> -> ProcessLaunch<'Thread>)
        (streams : Map<int, LaunchDescriptor>)
        (leader : 'Thread)
        (cpu : CpuId)
        (image : UnixBootImage)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        let launch = launch streams leader cpu |> configure

        UnixBootImage.tryBoot launch image |> Configured.expectOk BootRefusal.describe

    /// `bootAnyWith` with the launch as `ProcessLaunch.create` makes it.
    let bootAny<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (streams : Map<int, LaunchDescriptor>)
        (leader : 'Thread)
        (cpu : CpuId)
        (image : UnixBootImage)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        bootAnyWith id streams leader cpu image

    /// `bootAnyWith`, for the types nearly every test uses: threads named by
    /// numbers, handlers by strings, and one address.
    let bootWith
        (configure : ProcessLaunch<int> -> ProcessLaunch<int>)
        (streams : Map<int, LaunchDescriptor>)
        (leader : int)
        (cpu : CpuId)
        (image : UnixBootImage)
        : UnixSystem<int, string, unit>
        =
        bootAnyWith configure streams leader cpu image

    /// `bootWith` with the launch as `ProcessLaunch.create` makes it.
    let boot
        (streams : Map<int, LaunchDescriptor>)
        (leader : int)
        (cpu : CpuId)
        (image : UnixBootImage)
        : UnixSystem<int, string, unit>
        =
        bootAny streams leader cpu image

    /// `ProcessLaunch.withCredentials`, which the test means to admit them.
    let credentials<'Thread when 'Thread : comparison>
        (credentials : Credentials)
        (launch : ProcessLaunch<'Thread>)
        : ProcessLaunch<'Thread>
        =
        ProcessLaunch.withCredentials credentials launch

    /// `ProcessLaunch.withUmask`, which the test means to admit it.
    let umask<'Thread when 'Thread : comparison>
        (umask : PermissionBits)
        (launch : ProcessLaunch<'Thread>)
        : ProcessLaunch<'Thread>
        =
        ProcessLaunch.withUmask umask launch
