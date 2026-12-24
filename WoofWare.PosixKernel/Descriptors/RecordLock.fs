namespace WoofWare.PosixKernel

/// The kind of a record lock, which `fcntl(2)` takes on a range of a file's bytes for a process.
[<RequireQualifiedAccess>]
type internal RecordLockMode =
    /// `F_RDLCK`. Any number of processes may hold this on one byte at once.
    | Read
    /// `F_WRLCK`. Excludes every other process's lock on the byte, of either kind.
    | Write

/// A record lock one process holds: the bytes from `First` to `Last`, both of them included.
type internal RecordLock =
    {
        Mode : RecordLockMode
        First : int64
        /// `System.Int64.MaxValue` for a lock that runs to the end of the file, however far that moves.
        Last : int64
    }

/// The record locks one process holds on one file: in order, with no byte in two of them, and as few
/// as say the same thing, so that two values are equal when they hold the same bytes the same way.
type internal RecordLocks = private | RecordLocks of RecordLock list

[<RequireQualifiedAccess>]
module internal RecordLocks =

    let empty : RecordLocks = RecordLocks []

    let toList (locks : RecordLocks) : RecordLock list =
        let (RecordLocks locks) = locks
        locks

    /// What `locks` holds of the bytes outside `first` to `last`.
    let private outside (first : int64) (last : int64) (locks : RecordLock list) : RecordLock list =
        locks
        |> List.collect (fun lock ->
            [
                // Neither end overflows: `first` is past one byte of the lock, and `last` is short of one.
                if lock.First < first then
                    { lock with
                        Last = min lock.Last (first - 1L)
                    }
                if lock.Last > last then
                    { lock with
                        First = max lock.First (last + 1L)
                    }
            ]
        )

    /// `locks` with nothing held from `first` to `last`, both included.
    let unlock (first : int64) (last : int64) (locks : RecordLocks) : RecordLocks =
        RecordLocks (outside first last (toList locks))

    /// `locks` with `lock` in place of whatever they held of its bytes.
    let acquire (lock : RecordLock) (locks : RecordLocks) : RecordLocks =
        let sorted =
            lock :: outside lock.First lock.Last (toList locks)
            |> List.sortBy (fun lock -> lock.First)

        let joined =
            ([], sorted)
            ||> List.fold (fun joined lock ->
                match joined with
                | before :: rest when before.Mode = lock.Mode && before.Last = lock.First - 1L ->
                    { before with
                        Last = lock.Last
                    }
                    :: rest
                | joined -> lock :: joined
            )

        RecordLocks (List.rev joined)

    /// Whether another process could not be granted `wanted` while `locks` are held.
    let conflict (wanted : RecordLock) (locks : RecordLocks) : bool =
        toList locks
        |> List.exists (fun held ->
            held.First <= wanted.Last
            && wanted.First <= held.Last
            && (held.Mode = RecordLockMode.Write || wanted.Mode = RecordLockMode.Write)
        )

    /// Whether `locks` are what the functions of this module build: none of no bytes, in order, no byte
    /// held twice, and none that could be one with the next.
    let isCanonical (locks : RecordLocks) : bool =
        let locks = toList locks

        List.forall (fun lock -> 0L <= lock.First && lock.First <= lock.Last) locks
        && List.pairwise locks
           |> List.forall (fun (before, after) ->
               before.Last < after.First
               && (before.Mode <> after.Mode || before.Last < after.First - 1L)
           )
