namespace WoofWare.PosixKernel

/// A `struct msghdr`, as the client read it from the process's memory when
/// `sendmsg(2)` or `recvmsg(2)` read it: each pointer as the client classifies
/// the storage it names, and each count as the raw bits of the field, in the
/// flavour's own width.
///
/// The client decodes the structure by its platform's layout, which this
/// kernel does not check: a field read from the wrong offset is a field this
/// kernel takes at its word. `msg_flags` is not here, since neither call uses
/// what it holds.
type MessageHeader<'Address> =
    {
        /// `msg_name`. A NULL one is `UserBuffer.Unmapped 0UL`.
        MessageName : UserBuffer<'Address>
        /// `msg_namelen`, a `socklen_t`.
        MessageNameLength : uint32
        /// `msg_iov`, the iovec array.
        MessageVectors : UserBuffer<'Address>
        /// `msg_iovlen`: Linux's `size_t`, or Darwin's `int`, its 32 bits as an
        /// unsigned number (so -1 is 0xFFFFFFFF).
        MessageVectorCount : uint64
        /// `msg_control`. A NULL one is `UserBuffer.Unmapped 0UL`.
        MessageControl : UserBuffer<'Address>
        /// `msg_controllen`: Linux's `size_t`, or Darwin's `socklen_t`.
        MessageControlLength : uint64
    }

/// A `struct iovec` of the array that a `MessageHeader` names, as the client
/// read it from the process's memory.
type IoVector<'Address> =
    {
        /// `iov_base`, as the client classifies the storage it names.
        VectorBase : UserBuffer<'Address>
        /// `iov_len`, a `size_t`.
        VectorLength : uint64
    }

/// What a sleeping `recvmsg(2)` keeps of its arguments beside its iovecs: what
/// it needs to write its header once it receives something.
///
/// Its representation is internal, so a later version may change what it holds
/// without breaking a client; a client builds none.
type ParkedReceiveMessage<'Address> =
    internal
        {
            /// The `struct msghdr`, as the call was given it.
            Message : UserBuffer<'Address>
            /// What the call read there before it slept.
            Header : MessageHeader<'Address>
            /// The call's flag word, raw.
            Flags : int
        }

[<RequireQualifiedAccess>]
module ParkedReceiveMessage =
    /// The `struct msghdr` the call was given, exactly as it was given.
    let message<'Address> (parked : ParkedReceiveMessage<'Address>) : UserBuffer<'Address> = parked.Message

    /// The `msg_name` that the call read there before it slept, which is where
    /// it writes its source, whatever the header holds by then.
    let name<'Address> (parked : ParkedReceiveMessage<'Address>) : UserBuffer<'Address> = parked.Header.MessageName

    /// The `msg_control` that the call read there before it slept, which is where
    /// it writes a control message, whatever the header holds by then.
    let control<'Address> (parked : ParkedReceiveMessage<'Address>) : UserBuffer<'Address> =
        parked.Header.MessageControl
