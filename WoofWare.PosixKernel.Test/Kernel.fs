namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// A test's reach into the kernel-wide internals of a system, which belong to
/// no one process: its machine, and which thread each of its processors runs
/// with how long it has been up. Every test reads and writes those through
/// here, rather than through the `UnixSystem` record's fields, so that a
/// change to what a `UnixSystem` holds changes this module, `Proc` and `Lone`
/// alone (`scripts/check-test-boundaries.py`).
///
/// A test that needs only what a client can see asks the public query instead
/// (`UnixSystem.platform`, `fileSystem`, `openFiles`, `nanosecondsSinceBoot`,
/// `advanceClock`, ...).
[<RequireQualifiedAccess>]
module internal Kernel =

    /// The machine `system` runs on.
    let machine<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixMachineState
        =
        system.Machine

    /// `system` with its machine rewritten by `f`.
    let mapMachine<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : UnixMachineState -> UnixMachineState)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine = f system.Machine
        }

    /// `system` with `machine` as its machine.
    let withMachine<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (machine : UnixMachineState)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        { system with
            Machine = machine
        }

    /// How long `system`'s machine has been up, and which thread each of its
    /// processors runs.
    let scheduling<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSchedulingState
        =
        system.Scheduling

    /// `system` with its scheduling rewritten by `f`.
    let mapScheduling<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (f : UnixSchedulingState -> UnixSchedulingState)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : UnixSystem<'Thread, 'Handler, 'Address>
        =
        { system with
            Scheduling = f system.Scheduling
        }

    /// The numbering `system`'s signals are read under: its platform's,
    /// whichever process asks.
    let signalNumbering<'Thread, 'Handler, 'Address
        when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : SignalNumbering
        =
        SimulatedUnixPlatform.signalNumbering (UnixSystem.platform system)
