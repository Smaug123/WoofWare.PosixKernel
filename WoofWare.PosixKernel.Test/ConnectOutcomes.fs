namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// A `UnixConnection.connect`'s outcome, for a test about what a connect
/// answers rather than about whether it sleeps.
[<RequireQualifiedAccess>]
module internal ConnectOutcomes =

    /// A connect's result as the answer it returned, failing the test if the
    /// call slept or restarted. No connect sleeps in this version: the one that
    /// would, to a full listener, is refused.
    let answered<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (result : Result<SyscallOutcome * UnixSystem<'Thread, 'Handler, 'Address>, ConnectRefusal>)
        : Result<SyscallAnswer * UnixSystem<'Thread, 'Handler, 'Address>, ConnectRefusal>
        =
        result
        |> Result.map (fun (outcome, after) ->
            match outcome with
            | SyscallOutcome.Answered answer -> answer, after
            | SyscallOutcome.WouldBlock _
            | SyscallOutcome.Interrupted -> failwith $"expected a connect that returns, got %A{outcome}"
        )
