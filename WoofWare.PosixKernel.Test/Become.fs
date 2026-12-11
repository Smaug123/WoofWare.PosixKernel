namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// Changing who a running process is, through the syscalls, as a privileged
/// program does it: the supplementary groups first, then the group IDs, then
/// the user IDs, since giving up the user ID is what gives up the privilege
/// the first two steps need.
///
/// Linux only: Darwin has no `setresuid` or `setresgid`.
[<RequireQualifiedAccess>]
module Become =

    let private completed<'Thread, 'Handler, 'Refusal, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (what : string)
        (result : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, 'Refusal>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        match result with
        | Ok (SyscallAnswer.Completed 0L, system) -> system
        | other -> failwith $"Become: %s{what} did not complete: %A{other}"

    let private setGroups<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (groups : GroupId list)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        UnixCredentials.trySetgroups
            (Callers.leader system)
            (List.length groups)
            (GroupListWords.Readable (groups |> List.map GroupId.toUInt32))
            system
        |> completed "setgroups"

    let private setResGid<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (real : GroupId option)
        (effective : GroupId option)
        (saved : GroupId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        UnixCredentials.trySetresgid (Callers.leader system) real effective saved system
        |> completed "setresgid"

    let private setResUid<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (real : UserId option)
        (effective : UserId option)
        (saved : UserId option)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        UnixCredentials.trySetresuid (Callers.leader system) real effective saved system
        |> completed "setresuid"

    /// The process, which must be privileged, as `credentials` in full: all
    /// six IDs and the supplementary groups.
    let fully<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (credentials : Credentials)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        system
        |> setGroups credentials.SupplementaryGroups
        |> setResGid (Some credentials.RealGroup) (Some credentials.EffectiveGroup) (Some credentials.SavedGroup)
        |> setResUid (Some credentials.RealUser) (Some credentials.EffectiveUser) (Some credentials.SavedUser)

    /// The process, whose real and saved user IDs must be 0, acting as
    /// `credentials`: its groups, and its effective user ID, with the real and
    /// saved user IDs left at 0 so that `rootAgain` can take privilege back.
    let temporarily<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (credentials : Credentials)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        system
        |> setGroups credentials.SupplementaryGroups
        |> setResGid (Some credentials.RealGroup) (Some credentials.EffectiveGroup) (Some credentials.SavedGroup)
        |> setResUid None (Some credentials.EffectiveUser) None

    /// The process, whose real or saved user ID is 0, privileged again: its
    /// effective user ID set back to 0, and nothing else changed.
    let rootAgain<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        setResUid None (Some UserId.root) None system
