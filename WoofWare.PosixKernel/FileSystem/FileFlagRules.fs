namespace WoofWare.PosixKernel

/// What Darwin's `lchflags(2)` or `fchflags(2)` does to the object it reached.
[<RequireQualifiedAccess>]
type internal FileFlagChange =
    /// Give the object this `UF_HIDDEN`, and no other flag. Its status-change
    /// time moves even if it had it already.
    | SetHidden of hidden : bool
    /// Answer the caller with this errno.
    | Fails of error : UnixError
    /// The word asks an unprivileged owner's object to hold flags which this
    /// kernel does not model.
    | UnmodelledFlags
    /// The caller does not own the object, or is privileged.
    | UnmeasuredCaller

/// The word Darwin's `chflags(2)` family takes, in `<sys/stat.h>`'s numbering.
[<RequireQualifiedAccess>]
module internal FileFlagRules =
    /// `UF_HIDDEN`: the object is not to be shown in a graphical listing. It
    /// changes nothing any call does.
    [<Literal>]
    let Hidden : uint32 = 0x8000u

    /// What a call with the raw `word` does to an object towards which the
    /// caller stands as `standing`.
    let change (standing : Standing) (word : uint32) : FileFlagChange =
        // Measured by `chflags-darwin.c` (BIT, WORD) on Darwin 27.3, uid 501,
        // on the caller's own file: bits 30 and 31 are ignored; a word holding
        // bit 7 (UF_DATAVAULT) or any of bits 16 to 29 is EPERM whatever else
        // it holds; every other word succeeds, and `st_flags` then holds it,
        // but for UF_COMPRESSED. Of those flags this library models
        // UF_HIDDEN: UF_IMMUTABLE, UF_APPEND and UF_NOUNLINK change what other
        // calls do.
        let ignored = 0xC0000000u
        let privileged = 0x3FFF0080u

        match standing.Privilege with
        | CallerPrivilege.Privileged -> FileFlagChange.UnmeasuredCaller
        | CallerPrivilege.Unprivileged ->

        if not standing.Owns then
            FileFlagChange.UnmeasuredCaller
        elif word &&& privileged <> 0u then
            FileFlagChange.Fails UnixError.EPERM
        else

        match word &&& ~~~ignored with
        | 0u -> FileFlagChange.SetHidden false
        | Hidden -> FileFlagChange.SetHidden true
        | _ -> FileFlagChange.UnmodelledFlags
