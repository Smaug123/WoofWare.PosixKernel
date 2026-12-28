namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open WoofWare.PosixKernel

/// A caller of `select(2)` whose sets are readable and hold the descriptors
/// given, for a test about what a select reports rather than about its copies: the
/// call made through the library's public protocol, stopping at the copy and then
/// passing the sets.
[<RequireQualifiedAccess>]
module internal SelectCall =

    /// A set of `bytes` bytes holding `fds`, each below `8 * bytes`.
    let setOf (bytes : int) (fds : int list) : ImmutableArray<byte> =
        ImmutableArray.CreateRange (
            Seq.init
                bytes
                (fun index ->
                    fds
                    |> Seq.filter (fun fd -> fd / 8 = index)
                    |> Seq.distinct
                    |> Seq.sumBy (fun fd -> 1uy <<< (fd % 8))
                )
        )

    /// The descriptors `set` holds, in ascending order.
    let descriptorsIn (set : ImmutableArray<byte>) : int list =
        [
            for fd in 0 .. 8 * set.Length - 1 do
                if (set.[fd / 8] >>> (fd % 8)) &&& 1uy = 1uy then
                    fd
        ]

    /// `UnixSelect.trySelect` of the first `nfds` descriptors, each set null where
    /// it is `None`, with a timeout of `timeout` seconds and microseconds.
    let trySelectOf<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (nfds : int)
        (read : int list option)
        (write : int list option)
        (error : int list option)
        (timeout : (int64 * int) option)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : Result<SelectOutcome * UnixSystem<'Thread, 'Handler, unit>, SelectRefusal>
        =
        let pointer (set : int list option) : UserBuffer<unit> =
            match set with
            | Some _ -> UserBuffer.Mapped ()
            | None -> UserBuffer.Unmapped 0UL

        let timeout =
            match timeout with
            | Some timeout -> TimevalArgument.Readable timeout
            | None -> TimevalArgument.Null

        UnixSelect.trySelect caller nfds (pointer read) (pointer write) (pointer error) timeout system
        |> CallProgress.resumeWith (fun paused ->
            let set (fds : int list option) : ImmutableArray<byte> =
                match fds with
                | Some fds -> setOf (PausedSelect.setBytes paused) fds
                | None -> ImmutableArray.Empty

            UnixSelect.trySelectWithSets
                {
                    ReadSet = set read
                    WriteSet = set write
                    ErrorSet = set error
                }
                paused
        )

    /// `trySelectOf` as many descriptors as the sets need, none of them null.
    let trySelect<'Thread, 'Handler when 'Thread : comparison and 'Handler : equality>
        (caller : Caller<'Thread>)
        (read : int list)
        (write : int list)
        (error : int list)
        (timeout : (int64 * int) option)
        (system : UnixSystem<'Thread, 'Handler, unit>)
        : Result<SelectOutcome * UnixSystem<'Thread, 'Handler, unit>, SelectRefusal>
        =
        let nfds = 1 + List.fold max -1 (read @ write @ error)
        trySelectOf caller nfds (Some read) (Some write) (Some error) timeout system
