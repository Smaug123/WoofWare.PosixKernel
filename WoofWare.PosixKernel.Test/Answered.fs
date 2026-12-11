namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// The syscalls whose only refusals are rows a filesystem the caller owns
/// throughout never reaches, answered: a refusal fails the test that made the
/// call, naming it.
[<RequireQualifiedAccess>]
module internal Answered =

    let openPath<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (path : UnixPath)
        (flags : OpenFlags)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : DescriptorAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match OpenFlagWords.openPath (PathArg.ofPath path) flags mode system with
        | Ok answer -> answer
        | Error refusal -> failwith $"open(%O{path}) was refused: %s{OpenRefusal.describe refusal}"

    /// `unlink(2)` by `caller`.
    let unlink<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (path : UnixPath)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match UnixNamespace.tryUnlink caller (PathArg.ofPath path) system with
        | Ok answer -> answer
        | Error refusal -> failwith $"unlink(%O{path}) was refused: %s{RemovalRefusal.describe refusal}"

    /// `rmdir(2)` by `caller`.
    let rmdir<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (path : UnixPath)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match UnixNamespace.tryRmdir caller (PathArg.ofPath path) system with
        | Ok answer -> answer
        | Error refusal -> failwith $"rmdir(%O{path}) was refused: %s{RemovalRefusal.describe refusal}"

    /// `mkdir(2)` by `caller`.
    let mkdir<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (mode : int)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match UnixNamespace.tryMkdir caller path mode system with
        | Ok answer -> answer
        | Error refusal -> failwith $"mkdir was refused: %s{PathRefusal.describe refusal}"

    /// `chdir(2)` by `caller`.
    let chdir<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : SyscallAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match UnixPathResolution.tryChdir caller path system with
        | Ok answer -> answer
        | Error refusal -> failwith $"chdir was refused: %s{PathRefusal.describe refusal}"

    /// `statfs(2)` by `caller`.
    let statfs<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (path : PathArgumentBytes)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : FileSystemStatisticsAnswer
        =
        match UnixPathResolution.tryStatfs caller path (UserBuffer.Mapped ()) system with
        | Ok answer -> answer
        | Error refusal -> failwith $"statfs was refused: %s{StatFsRefusal.describe refusal}"

    /// A path walk's outcome as the errno a syscall answers, failing the test
    /// on a refusal: for a walk through a filesystem the test built, which
    /// mounts nothing this kernel refuses to walk.
    let errno<'a> (result : Result<'a, PathFailure>) : Result<'a, UnixError> =
        match result with
        | Ok value -> Ok value
        | Error (PathFailure.Errno error) -> Error error
        | Error (PathFailure.Refused refusal) ->
            failwith $"expected a walk to answer, but it was refused: %s{PathRefusal.describe refusal}"

    /// The answer of a rule or verdict whose refusals the test that asked it
    /// cannot reach, failing that test on a refusal.
    let unrefused<'answer, 'refusal> (result : Result<'answer, 'refusal>) : 'answer =
        match result with
        | Ok answer -> answer
        | Error refusal -> failwith $"expected an answer, but it was refused: %A{refusal}"

    /// `dup(2)` by `caller`, which must not reach the descriptor bound.
    let dup<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (fd : int)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : DescriptorAnswer * UnixSystem<'Thread, 'Handler, unit>
        =
        match UnixDescriptor.tryDup caller fd system with
        | Ok answer -> answer
        | Error refusal -> failwith $"dup(%d{fd}) was refused: %s{DescriptorLimitRefusal.describe refusal}"
