namespace WoofWare.PosixKernel.Test

open WoofWare.PosixKernel

/// `UnixReadWrite.pread` of anything but a device that draws from the entropy
/// pool, which changes nothing: the answer alone, failing the test that made
/// the call if the system came back changed.
[<RequireQualifiedAccess>]
module internal PReadUnchanged =

    let pread<'Thread, 'Handler, 'Address when 'Thread : comparison and 'Handler : equality and 'Address : equality>
        (fd : int)
        (buffer : UserBuffer<'Address>)
        (count : uint64)
        (offset : int64)
        (system : UnixSystem<'Thread, 'Handler, 'Address>)
        : Result<ReadAnswer, BufferRefusal>
        =
        match UnixReadWrite.tryPread (Callers.leader system) fd buffer count offset system with
        | Error (PReadRefusal.Buffer refusal) -> Error refusal
        | Error (PReadRefusal.DevfsDirectory inode) ->
            failwith
                $"pread(%d{fd}) reached directory %O{inode} on Darwin's devfs, which no caller of this helper asks about"
        | Error PReadRefusal.PartialFault -> failwith $"pread(%d{fd}), of one buffer, was refused as a partial fault"
        | Ok (answer, after) ->
            if after <> system then
                failwith $"pread(%d{fd}, %d{count}@%d{offset}) answered %A{answer} and changed the system"

            Ok answer
