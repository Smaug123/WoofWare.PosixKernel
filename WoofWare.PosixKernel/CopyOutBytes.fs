namespace WoofWare.PosixKernel

open System
open System.Collections.Immutable

/// Bytes a call hands the client to store in the process's buffer: how many
/// there are, and what they are.
///
/// A description rather than, necessarily, the bytes themselves: the count
/// never needs any byte built, and a source whose bytes could be many, such
/// as a regular file or the entropy pool, builds them only when they are
/// fetched. The client fetches them all at once or a range at a time into
/// storage of its own. Every range of the same value is the same, however
/// often it is fetched, and fetching changes nothing else. A value keeps what
/// it describes, such as the bytes a file held when it was read, for as long
/// as the client holds the value.
///
/// Empty means that nothing is to be stored: the client stores no byte, and
/// does not touch the buffer.
///
/// Two values are equal when they hold the same bytes, wherever those come
/// from.
[<RequireQualifiedAccess>]
[<CustomEquality ; NoComparison>]
[<StructuredFormatDisplay("{Display}")>]
type CopyOutBytes =
    private
    | Built of bytes : ImmutableArray<byte>
    | Drawn of draw : EntropyDraw
    // The `count` bytes of `contents` from `offset`, all of which lie within
    // it. `FileContents` is immutable, so these are the bytes the file held
    // when the value was made, whatever happens to the file afterwards.
    | FileRange of contents : FileContents * offset : int64 * count : int

    /// How many bytes there are.
    member this.Length : int =
        match this with
        | CopyOutBytes.Built bytes -> bytes.Length
        | CopyOutBytes.Drawn draw -> EntropyDraw.count draw
        | CopyOutBytes.FileRange (_, _, count) -> count

    /// Whether there are no bytes, so that nothing is stored.
    member this.IsEmpty : bool = this.Length = 0

    // The `length` bytes that start `offset` bytes in, which the caller has
    // checked lie within the value.
    member internal this.Range (offset : int) (length : int) : ImmutableArray<byte> =
        match this with
        | CopyOutBytes.Built bytes -> ImmutableArray.Create (bytes, offset, length)
        | CopyOutBytes.Drawn draw -> EntropyDraw.range offset length draw
        | CopyOutBytes.FileRange (contents, start, _) -> FileContents.read (start + int64 offset) length contents

    member private this.Display : string =
        let shown = min this.Length 32

        let prefix =
            this.Range 0 shown |> Seq.map (fun b -> b.ToString "x2") |> String.concat " "

        let ellipsis = if this.Length > shown then " ..." else ""
        $"CopyOutBytes (%d{this.Length} bytes: %s{prefix}%s{ellipsis})"

    override this.ToString () : string = this.Display

    override this.Equals (other : obj) : bool =
        match other with
        | :? CopyOutBytes as other ->
            // Compared a chunk at a time, so that comparing two long values
            // never builds either whole.
            let byChunks () : bool =
                let chunk = 65536

                this.Length = other.Length
                && seq { 0..chunk .. this.Length - 1 }
                   |> Seq.forall (fun offset ->
                       let length = min chunk (this.Length - offset)
                       (this.Range offset length).AsSpan().SequenceEqual ((other.Range offset length).AsSpan ())
                   )

            match this, other with
            | CopyOutBytes.Built a, CopyOutBytes.Built b -> a.AsSpan().SequenceEqual (b.AsSpan ())
            // The same draw is the same bytes, built or not.
            | CopyOutBytes.Drawn a, CopyOutBytes.Drawn b when a = b -> true
            // The same range of the same file is the same bytes.
            | CopyOutBytes.FileRange (a, aOffset, aCount), CopyOutBytes.FileRange (b, bOffset, bCount) when
                Object.ReferenceEquals (a, b) && aOffset = bOffset && aCount = bCount
                ->
                true
            | _ -> byChunks ()
        | _ -> false

    // The length and the first few bytes, which equal values share whatever
    // their sources, so that distinct values of one length rarely collide,
    // and hashing never builds more than those few.
    override this.GetHashCode () : int =
        // Combined by hand rather than with `System.HashCode`, whose seed
        // differs from one process to the next.
        let mutable hash = this.Length

        let prefix = this.Range 0 (min this.Length 16)

        for i in 0 .. prefix.Length - 1 do
            hash <- hash * 31 + int prefix.[i]

        hash

[<RequireQualifiedAccess>]
module CopyOutBytes =
    /// No bytes.
    let empty : CopyOutBytes = CopyOutBytes.Built ImmutableArray.Empty

    /// `bytes`, which the value shares rather than copies.
    let internal ofImmutableArray (bytes : ImmutableArray<byte>) : CopyOutBytes =
        if bytes.IsDefault then
            invalidArg
                (nameof bytes)
                "CopyOutBytes.ofImmutableArray: bytes is the default ImmutableArray, whose underlying array is null. That is no bytes; pass ImmutableArray<byte>.Empty."

        CopyOutBytes.Built bytes

    /// The bytes of `draw`, produced only when they are fetched.
    let internal ofEntropyDraw (draw : EntropyDraw) : CopyOutBytes = CopyOutBytes.Drawn draw

    /// The `count` bytes of `contents` from `offset`, produced only when they
    /// are fetched. They must all lie within the file.
    let internal ofFileRange (contents : FileContents) (offset : int64) (count : int) : CopyOutBytes =
        if offset < 0L || count < 0 || offset > FileContents.length contents - int64 count then
            invalidArg
                (nameof count)
                $"CopyOutBytes.ofFileRange: %d{count} bytes at offset %d{offset} do not lie within a file of %d{FileContents.length contents} bytes."

        if count = 0 then
            CopyOutBytes.Built ImmutableArray.Empty
        else
            CopyOutBytes.FileRange (contents, offset, count)

    /// How many bytes there are. Costs the same whatever the count: it builds
    /// no byte.
    let count (bytes : CopyOutBytes) : int = bytes.Length

    /// The `length` bytes that start `offset` bytes in. Throws
    /// `ArgumentOutOfRangeException` unless both are non-negative and the
    /// range lies within the value.
    let range (offset : int) (length : int) (bytes : CopyOutBytes) : ImmutableArray<byte> =
        let count = bytes.Length

        let outside (parameter : string) : exn =
            Refusal.exceptionOf
                "CopyOutBytes.range"
                (RefusalKind.OutOfRange parameter)
                $"%d{length} bytes at offset %d{offset} do not lie within %d{count} bytes"

        if offset < 0 || offset > count then
            raise (outside "offset")

        if length < 0 || length > count - offset then
            raise (outside "length")

        bytes.Range offset length

    /// Every byte, built at once.
    let bytes (bytes : CopyOutBytes) : ImmutableArray<byte> =
        match bytes with
        | CopyOutBytes.Built built -> built
        | CopyOutBytes.Drawn draw -> EntropyDraw.bytes draw
        | CopyOutBytes.FileRange (contents, offset, count) -> FileContents.read offset count contents
