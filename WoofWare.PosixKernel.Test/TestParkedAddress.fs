namespace WoofWare.PosixKernel.Test

open System.Collections.Immutable
open FsCheck
open FsCheck.FSharp
open NUnit.Framework
open WoofWare.PosixKernel

/// A call that sleeps keeps the client's own address for each buffer it holds
/// (`UserBuffer.Mapped`), exactly as the client gave it, so that a woken call
/// can name the storage it reads or writes without the client remembering it.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestParkedAddress =

    type private World = UnixSystem<int, string, string>

    let private config : Config = Config.QuickThrowOnFailure.WithMaxTest 50

    let private port : uint16 = 6400us

    /// A connected TCP pair on a Linux system, both ends blocking: the
    /// client's descriptor, then the accepted one. Every address the setup
    /// passes is `setup`.
    let private connected () : int * int * World =
        let system : World =
            UnixSystem.initial<int, string, string> SimulatedUnixPlatform.linuxArm64
            |> Launched.boot UnixSystem.pipedStandardStreams 0 (CpuId 0)
            |> Threads.ensure 1

        let leader = Callers.leader system
        let platform = UnixSystem.platform system
        let endpoint = Ipv4Endpoint.ofParts Ipv4Address.loopback port

        let listener, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match
                CopyIn.bindAs leader listener (UserBuffer.Mapped "setup") 16u (CopyIn.inet platform endpoint) system
            with
            | Ok (BindAnswer.Bound _, system) -> system
            | other -> failwith $"bind: %A{other}"

        let system =
            match UnixSocket.tryListen leader listener 8 system with
            | Ok (ListenAnswer.Listening _, system) -> system
            | other -> failwith $"listen: %A{other}"

        let client, system =
            NewSocket.createAs leader SocketDomain.Inet SocketKind.Stream SocketProtocol.Tcp system

        let system =
            match
                CopyIn.connectAs leader client (UserBuffer.Mapped "setup") 16u (CopyIn.inet platform endpoint) system
            with
            | Ok (SyscallAnswer.Completed 0L, system) -> system
            | other -> failwith $"connect: %A{other}"

        match UnixConnection.tryAccept leader listener (UserBuffer.Mapped "setup") (Some 16u) 0 system with
        | Ok (AcceptOutcome.Accepted (accepted, _), system) -> client, accepted, system
        | other -> failwith $"accept: %A{other}"

    [<Test>]
    let ``a blocking read that sleeps holds the address it was given`` () : unit =
        let property (NonNull (token : string)) =
            let client, _, system = connected ()

            match UnixReadWrite.tryRead (Callers.leader system) client (UserBuffer.Mapped token) 100UL system with
            | Ok (ReadOutcome.WouldBlock _, system) ->
                match Lone.parkedIn 0 system with
                | Some (ParkedSyscall.ConnectionRead read) -> read.Buffer = UserBuffer.Mapped token
                | other -> failwith $"the read is parked as %A{other}"
            | other -> failwith $"the read did not sleep: %A{other}"

        Check.One (config, Prop.forAll (ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>) property)

    [<Test>]
    let ``a blocking write made through step that sleeps holds the address it was given`` () : unit =
        // More than the model's buffers hold on both sides, so the write
        // sleeps having sent some.
        let count = 16 * 1024 * 1024
        let bytes = ImmutableArray.Create<byte> (Array.zeroCreate<byte> count)

        let property (NonNull (token : string)) =
            let client, _, system = connected ()

            let call =
                Syscall.Write (client, CopiedArgument.Readable (token, bytes), uint64 count)

            match UnixSystem.tryStep (Callers.leader system) call system with
            | Ok (SteppedCall.Write (ProcessFate.Continues (WriteOutcome.WouldBlock _, system), _)) ->
                match Lone.parkedIn 0 system with
                | Some (ParkedSyscall.ConnectionWrite write) -> write.Buffer = UserBuffer.Mapped token
                | other -> failwith $"the write is parked as %A{other}"
            | other -> failwith $"the write did not sleep: %A{other}"

        Check.One (config.WithMaxTest 10, Prop.forAll (ArbMap.defaults |> ArbMap.arbitrary<NonNull<string>>) property)
