namespace WoofWare.PosixKernel

/// The storage a call moves bytes into or out of, exactly as the call was
/// given it: one buffer, or several that the call fills or empties in order as
/// though they lay end to end.
///
/// A sleeping call's park holds one, so that what the call goes on to copy
/// when it is woken is found from the park alone.
[<RequireQualifiedAccess>]
type TransferBuffer<'Address> =
    /// The one buffer of a call such as `read(2)`, `write(2)`, `recv(2)` or
    /// `send(2)`.
    | Single of buffer : UserBuffer<'Address>
    /// The iovecs of a call such as `readv(2)`, `writev(2)` or `sendmsg(2)`, in order, as the call copied
    /// them in: each base exactly as it was given, and each length cut so that
    /// the lengths total the call's count. A length can be 0.
    | Vectors of vectors : IoVector<'Address> list

/// What a copy of some of a `TransferBuffer`'s bytes comes to, as far as the
/// storage decides it.
[<RequireQualifiedAccess>]
type internal TransferCopy =
    /// Every byte is in real storage, so the copy moves them all.
    | Whole
    /// The copy faults at its first byte, and the call has moved none before
    /// it.
    | Faults
    /// The copy faults once the call has moved some bytes.
    | FaultsPartWay
    /// The copy reaches storage this kernel cannot answer for.
    | Refused of BufferRefusal

/// Why this kernel will not answer a call that reaches its copy.
[<RequireQualifiedAccess>]
type internal TransferRefusal =
    /// The storage has no answer at the copy.
    | Buffer of BufferRefusal
    /// The copy faults once the call has moved some bytes.
    | PartialFault

[<RequireQualifiedAccess>]
module internal TransferBuffer =
    /// What a copy of `count` bytes, which must be positive, comes to, starting
    /// `first` bytes into `buffer`: those before `first` are ones the call has
    /// moved already.
    let copy (first : int) (count : int) (buffer : TransferBuffer<'Address>) : TransferCopy =
        if first < 0 || count <= 0 then
            failwith
                $"TransferBuffer.copy: a copy of %d{count} bytes from byte %d{first} moves nothing, or starts before the buffer does (this is a bug in this library)."

        // The storage of each buffer that holds some of the bytes, in order.
        let met : UserBuffer<'Address> list =
            match buffer with
            | TransferBuffer.Single buffer -> [ buffer ]
            | TransferBuffer.Vectors vectors ->
                let first = uint64 first
                let stop = first + uint64 count

                let met, total =
                    (0UL, vectors)
                    ||> List.mapFold (fun start vector ->
                        let last = start + vector.VectorLength

                        (if max start first < min last stop then
                             Some vector.VectorBase
                         else
                             None),
                        last
                    )

                if stop > total then
                    failwith
                        $"TransferBuffer.copy: a copy of %d{count} bytes from byte %d{first} runs past iovecs of %d{total} bytes (this is a bug in this library)."

                List.choose id met

        let isMapped (buffer : UserBuffer<'Address>) : bool =
            match buffer with
            | UserBuffer.Mapped _ -> true
            | UserBuffer.Unmapped _
            | UserBuffer.Opaque
            | UserBuffer.Addressless -> false

        match List.tryFindIndex (isMapped >> not) met with
        | None -> TransferCopy.Whole
        | Some index ->
            match met.[index] with
            | UserBuffer.Mapped _ ->
                failwith "TransferBuffer.copy: a mapped buffer is not mapped (this is a bug in this library)."
            | UserBuffer.Unmapped _ when index = 0 && first = 0 -> TransferCopy.Faults
            | UserBuffer.Unmapped _ -> TransferCopy.FaultsPartWay
            | UserBuffer.Opaque -> TransferCopy.Refused BufferRefusal.OpaqueAtTransfer
            | UserBuffer.Addressless -> TransferCopy.Refused BufferRefusal.AddresslessAtTransfer

    /// `buffer` as the one buffer of a call that copies all of its bytes or
    /// none, such as a datagram's: the storage of the first iovec holding bytes
    /// that is not real storage, or, if every one is, of the first holding
    /// bytes. With no iovec holding bytes it is NULL.
    let asOne (buffer : TransferBuffer<'Address>) : UserBuffer<'Address> =
        match buffer with
        | TransferBuffer.Single buffer -> buffer
        | TransferBuffer.Vectors vectors ->
            let holding =
                vectors
                |> List.filter (fun vector -> vector.VectorLength > 0UL)
                |> List.map (fun vector -> vector.VectorBase)

            holding
            |> List.tryFind (fun buffer ->
                match buffer with
                | UserBuffer.Mapped _ -> false
                | UserBuffer.Unmapped _
                | UserBuffer.Opaque
                | UserBuffer.Addressless -> true
            )
            |> Option.orElse (List.tryHead holding)
            |> Option.defaultValue (UserBuffer.Unmapped 0UL)

    /// The one buffer of a call that takes no iovecs. Fails loudly, naming
    /// `caller`, for iovecs.
    let single (caller : string) (buffer : TransferBuffer<'Address>) : UserBuffer<'Address> =
        match buffer with
        | TransferBuffer.Single buffer -> buffer
        | TransferBuffer.Vectors vectors ->
            failwith
                $"%s{caller}: the call holds %d{List.length vectors} iovecs, and a call of its kind takes one buffer (this is a bug in this library)."
