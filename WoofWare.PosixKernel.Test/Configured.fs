namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// Boot-image and launch configuration a test means to be admitted, and what
/// `UnixBootImage.boot` would refuse a boot image for.
[<RequireQualifiedAccess>]
module internal Configured =

    /// The value of a configuration a test expects to be admitted; a refusal
    /// fails the test, described by `describe`, the refusal's own `describe`.
    let expectOk<'Value, 'Refusal> (describe : 'Refusal -> string) (result : Result<'Value, 'Refusal>) : 'Value =
        match result with
        | Ok value -> value
        | Error refusal ->
            failwith $"test bug: the kernel refused a value the test means it to admit: %s{describe refusal}"

    /// The setting that `boot` refuses `image` for, whatever is launched on
    /// it, and what kind of exception it raises; or `None` if it refuses none.
    let refusal (image : UnixBootImage) : (MachineSetting * RefusalKind) option =
        match UnixBootImage.tryMachine image with
        | Ok _ -> None
        | Error refusal -> Some (refusal.Setting, refusal.Kind)

    /// `UnixBootImage.withFileSystem`, or what is wrong with the seed, for
    /// which `boot` refuses the image.
    let tryFileSystem
        (createdAt : UnixTimestamp)
        (defaultOwner : InodeOwner)
        (seed : Map<DirectoryEntryName, SeedEntry>)
        (image : UnixBootImage)
        : Result<UnixBootImage, FileSystemSeedFault>
        =
        let image = UnixBootImage.withFileSystem createdAt defaultOwner seed image

        UnixBootImage.tryRealiseSeed image |> Result.map (fun _ -> image)

    /// `UnixBootImage.withDeviceFileSystem`, or what is wrong with the
    /// contents, for which `boot` refuses the image.
    let tryDeviceFileSystem
        (contents : Map<DirectoryEntryName, SeedEntry>)
        (image : UnixBootImage)
        : Result<UnixBootImage, DeviceFileSystemFault>
        =
        match UnixBootImage.deviceContentsFault (UnixBootImage.platform image) contents with
        | Some fault -> Error fault
        | None -> Ok (UnixBootImage.withDeviceFileSystem contents image)
