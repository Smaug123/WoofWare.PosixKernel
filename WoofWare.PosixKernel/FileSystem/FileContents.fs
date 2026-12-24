namespace WoofWare.PosixKernel

open System
open System.Collections.Immutable
open System.Runtime.InteropServices

/// The storage a file has been given ahead of the bytes written to it.
[<RequireQualifiedAccess>]
type internal FileReservation =
    /// None: a file has storage only for what was written.
    | Unreserved
    /// Every page from the start of the file up to this many, which is
    /// positive, whether or not the file is that long. `written` of them hold
    /// data, and the last does not: a page which does needs no reserving, so two
    /// files with storage for the same pages, holding the same data, are equal
    /// however each came by it.
    | Pages of count : int64 * written : int64
    /// Some, on a filesystem that does not say how much storage a file has. Only
    /// a file of no bytes has this: one of some bytes has storage either way, and
    /// has none once it is emptied, so nothing tells it from one given none.
    | Untracked

/// <summary>
/// The bytes held in a regular file.
/// </summary>
/// <remarks>
/// Two values are equal when they hold the same bytes and the same holes.
/// A range that reads as zero because nothing was written there is distinct from
/// one which was explicitly filled with zeros by a write, and so is storage the
/// file was given before anything was written to it.
/// </remarks>
[<CustomEquality>]
[<CustomComparison>]
[<StructuredFormatDisplay("{Display}")>]
type FileContents =
    private
        {
            Length : int64
            // Page `i` holds bytes `[i * pageSize, (i + 1) * pageSize)`, cut
            // short at `Length`, so that every page's length is a function of
            // its index and `Length` alone. A page absent here is a hole, which
            // reads as zeroes. When `Length` is a multiple of the page size,
            // page `Length / pageSize` may be held too, holding no bytes: a
            // page allocated past the end, which `allocatePage` can leave.
            //
            // A page is a view of memory nothing will change: an array a write
            // made for it alone, or a slice of the array a file was made from,
            // which `ImmutableArray` promises nothing changes.
            Pages : Map<int64, ReadOnlyMemory<byte>>
            // How many pages `Pages` holds, kept beside it because F#'s
            // `Map.Count` walks the whole map, and `stat` reads it.
            Held : int64
            // Storage given to the file ahead of its bytes. A page reserved and
            // not in `Pages` reads as zeroes, as a hole does.
            Reservation : FileReservation
        }

    member private this.Display : string =
        let shown = 32

        let prefix =
            let count = int (min this.Length (int64 shown))
            let bytes = Array.zeroCreate<byte> count

            for KeyValue (index, page) in this.Pages do
                // Only page 0 reaches into the first `shown` bytes, a page
                // being longer than `shown`.
                if index = 0L then
                    page.Span.Slice(0, min page.Length count).CopyTo (bytes.AsSpan ())

            bytes |> Array.map (fun b -> b.ToString "x2") |> String.concat " "

        let ellipsis = if this.Length > int64 shown then " ..." else ""
        $"FileContents (%d{this.Length} bytes, %d{this.Held} pages held: %s{prefix}%s{ellipsis})"

    /// <summary>
    /// A human-readable representation of this file (including a snippet and some diagnostic information about its size and layout).
    /// </summary>
    override this.ToString () : string = this.Display

    override this.Equals (other : obj) : bool =
        match other with
        | :? FileContents as other ->
            Object.ReferenceEquals (this, other)
            || this.Length = other.Length
               && this.Held = other.Held
               && this.Reservation = other.Reservation
               && Seq.forall2
                   (fun (KeyValue (i, p : ReadOnlyMemory<byte>)) (KeyValue (j, q : ReadOnlyMemory<byte>)) ->
                       i = j && p.Span.SequenceEqual q.Span
                   )
                   this.Pages
                   other.Pages
        | _ -> false

    /// <summary>
    /// A very permissive hash, incorporating only the length of the content.
    /// </summary>
    /// <remarks>
    /// The imprecision of this hash is for performance reasons: we don't want dictionary
    /// entries hashing the entire file contents, for example.
    /// </remarks>
    override this.GetHashCode () : int = hash this.Length

    interface IComparable with
        member this.CompareTo (other : obj) : int =
            match other with
            | :? FileContents as other ->
                match compare this.Length other.Length with
                | 0 ->
                    Seq.compareWith
                        (fun (KeyValue (i, p : ReadOnlyMemory<byte>)) (KeyValue (j, q : ReadOnlyMemory<byte>)) ->
                            match compare i j with
                            | 0 -> p.Span.SequenceCompareTo q.Span
                            | c -> c
                        )
                        this.Pages
                        other.Pages
                    |> fun pages ->
                        if pages = 0 then
                            compare this.Reservation other.Reservation
                        else
                            pages
                | c -> c
            | _ -> invalidArg "other" $"FileContents: cannot compare with %O{other}"

/// <summary>
/// Making and reading <c>FileContents</c>.
/// </summary>
[<RequireQualifiedAccess>]
module FileContents =

    // The granularity at which a write copies, and at which holes are kept.
    // This representation's alone, not any filesystem's block size; a block
    // size that is a multiple of it can be read off the pages held.
    let internal pageSize : int = 4096

    let private pageSize64 : int64 = int64 pageSize

    /// <summary>
    /// A file holding no bytes.
    /// </summary>
    let empty : FileContents =
        {
            Length = 0L
            Pages = Map.empty
            Held = 0L
            Reservation = FileReservation.Unreserved
        }

    /// <summary>How many bytes the file holds.</summary>
    /// <remarks>
    /// This includes bytes implicit in the presence of holes, including trailing holes.
    /// </remarks>
    let length (contents : FileContents) : int64 = contents.Length

    // How long page `index` is in a file `length` bytes long.
    let private pageLength (length : int64) (index : int64) : int =
        min pageSize64 (length - index * pageSize64) |> int

    /// <summary>
    /// Create a file holding exactly <c>bytes</c>, with no holes.
    /// </summary>
    /// <remarks>
    /// Shares <c>bytes</c> rather than copying it, so that a file of two gigabytes
    /// costs nothing more to make.
    /// This means <c>bytes</c> is retained until every page of it in the file
    /// has been written over or truncated away.
    /// </remarks>
    let ofImmutableArray (bytes : ImmutableArray<byte>) : FileContents =
        // `ImmutableArray` is a struct wrapping an array, so `default` carries a
        // null one. Rejected rather than treated as empty: a caller who wrote
        // `default` meant something, and an empty file would hide the mistake.
        if bytes.IsDefault then
            invalidArg
                (nameof bytes)
                "FileContents.ofImmutableArray: bytes is the default ImmutableArray, whose underlying array is null. That is not an empty file; pass ImmutableArray<byte>.Empty."

        let length = int64 bytes.Length
        let pageCount = (length + pageSize64 - 1L) / pageSize64

        let memory = bytes.AsMemory ()

        let pages =
            (Map.empty, seq { 0L .. pageCount - 1L })
            ||> Seq.fold (fun pages index ->
                Map.add index (memory.Slice (int (index * pageSize64), pageLength length index)) pages
            )

        {
            Length = length
            Pages = pages
            Held = pageCount
            Reservation = FileReservation.Unreserved
        }

    /// <summary>
    /// The bytes from <c>offset</c>, up to <c>count</c> of them, stopping at the end of
    /// the file.
    /// </summary>
    /// <remarks>
    /// Returns an empty array when <c>offset</c> is at or past the end of the file.
    /// </remarks>
    let read (offset : int64) (count : int) (contents : FileContents) : ImmutableArray<byte> =
        if offset < 0L then
            invalidArg (nameof offset) $"FileContents.read: offset %d{offset} is negative."

        if count < 0 then
            invalidArg (nameof count) $"FileContents.read: count %d{count} is negative."

        if offset >= contents.Length || count = 0 then
            ImmutableArray.Empty
        else

        // In `(0, count]`, so the conversion is exact.
        let transfer = min (int64 count) (contents.Length - offset) |> int
        let result = Array.zeroCreate<byte> transfer
        let last = offset + int64 transfer

        for index in offset / pageSize64 .. (last - 1L) / pageSize64 do
            match Map.tryFind index contents.Pages with
            // A hole, which the zero-initialised result already reads as.
            | None -> ()
            | Some page ->
                let pageStart = index * pageSize64
                let from = max offset pageStart
                let until = min last (pageStart + int64 page.Length)

                page.Span.Slice(int (from - pageStart), int (until - from)).CopyTo (result.AsSpan (int (from - offset)))

        // Wrapped rather than copied: nothing else holds `result`.
        ImmutableCollectionsMarshal.AsImmutableArray result

    /// <summary>
    /// Every byte the file holds, with holes filled by zeros.
    /// </summary>
    /// <exception cref="ArgumentException">The file is longer than can fit in an array.</exception>
    let toImmutableArray (contents : FileContents) : ImmutableArray<byte> =
        if contents.Length > int64 Array.MaxLength then
            invalidArg
                (nameof contents)
                $"FileContents.toImmutableArray: the file is %d{contents.Length} bytes long, more than the %d{Array.MaxLength} one array can hold."

        read 0L (int contents.Length) contents

    // `page`, the old contents of page `index`, at the length that index has in
    // a file `length` bytes long: cut short, or copied and padded with zeroes.
    let private resized (length : int64) (index : int64) (page : ReadOnlyMemory<byte>) : ReadOnlyMemory<byte> =
        let wanted = pageLength length index

        if wanted <= page.Length then
            page.Slice (0, wanted)
        else
            let bytes = Array.zeroCreate<byte> wanted
            page.Span.CopyTo (bytes.AsSpan ())
            ReadOnlyMemory<byte> bytes

    // The page that starts at or before the end of the file and reaches past
    // it, if one is held: the page the file's last byte is on, or the empty
    // page just past a page-aligned end. Its length is the only one that a
    // change of `Length` changes without the change touching it.
    let private finalPage (contents : FileContents) : (int64 * ReadOnlyMemory<byte>) option =
        let index = contents.Length / pageSize64
        Map.tryFind index contents.Pages |> Option.map (fun page -> index, page)

    // The pages of `contents` at the lengths they have in a file `length` bytes
    // long, which must be no shorter. Only the final page can change.
    let private extendedPages (length : int64) (contents : FileContents) : Map<int64, ReadOnlyMemory<byte>> =
        match finalPage contents with
        | None -> contents.Pages
        | Some (index, page) -> Map.add index (resized length index page) contents.Pages

    // A reservation of `count` pages, `written` of which are in `pages`: with no
    // page at its end that holds data.
    let rec private reservation
        (count : int64)
        (written : int64)
        (pages : Map<int64, ReadOnlyMemory<byte>>)
        : FileReservation
        =
        if count = 0L then
            FileReservation.Unreserved
        elif pages.ContainsKey (count - 1L) then
            reservation (count - 1L) (written - 1L) pages
        else
            FileReservation.Pages (count, written)

    /// The file after `bytes` are written at `offset`.
    ///
    /// The file grows to reach the end of the write, if it did not already;
    /// what lies between its old end and `offset` is a hole. A write of no
    /// bytes changes nothing, however far past the end it is aimed.
    let internal write (offset : int64) (bytes : ImmutableArray<byte>) (contents : FileContents) : FileContents =
        if bytes.IsDefault then
            invalidArg
                (nameof bytes)
                "FileContents.write: bytes is the default ImmutableArray, whose underlying array is null. That is not an empty write; pass ImmutableArray<byte>.Empty."

        if offset < 0L then
            invalidArg (nameof offset) $"FileContents.write: offset %d{offset} is negative."

        if offset > Int64.MaxValue - int64 bytes.Length then
            invalidArg
                (nameof offset)
                $"FileContents.write: %d{bytes.Length} bytes at offset %d{offset} end past Int64.MaxValue."

        if bytes.IsEmpty then
            contents
        else

        let last = offset + int64 bytes.Length
        let length = max contents.Length last

        let reserved, writtenBefore =
            match contents.Reservation with
            | FileReservation.Pages (count, written) -> count, written
            | FileReservation.Unreserved
            | FileReservation.Untracked -> 0L, 0L

        // `written` counts those of the reserved pages that hold data.
        let pages, held, written =
            ((extendedPages length contents, contents.Held, writtenBefore),
             seq { offset / pageSize64 .. (last - 1L) / pageSize64 })
            ||> Seq.fold (fun (pages, held, written) index ->
                let pageStart = index * pageSize64

                // Zero-initialised, which is what a hole and the page's growth
                // past the old end read as. A write never shortens a page. A
                // page of its own, never a slice of `bytes`, so that the file
                // holds nothing of the caller's buffer but what it keeps.
                let updated = Array.zeroCreate<byte> (pageLength length index)

                let held, written =
                    match Map.tryFind index pages with
                    | Some page ->
                        page.Span.CopyTo (updated.AsSpan ())
                        held, written
                    | None -> held + 1L, (if index < reserved then written + 1L else written)

                let from = max offset pageStart
                let until = min last (pageStart + int64 updated.Length)

                bytes.AsSpan(int (from - offset), int (until - from)).CopyTo (updated.AsSpan (int (from - pageStart)))

                Map.add index (ReadOnlyMemory<byte> updated) pages, held, written
            )

        {
            Length = length
            Pages = pages
            Held = held
            Reservation =
                match contents.Reservation with
                | FileReservation.Pages (count, _) -> reservation count written pages
                | FileReservation.Unreserved
                | FileReservation.Untracked -> FileReservation.Unreserved
        }

    // `truncate` of the bytes and the pages that hold them, whatever is reserved.
    let private truncated (length : int64) (contents : FileContents) : FileContents =
        if length < 0L then
            invalidArg (nameof length) $"FileContents.truncate: length %d{length} is negative."

        if length = contents.Length then
            // Measured on tmpfs: a truncation to the file's own length frees a
            // page allocated past its end.
            match finalPage contents with
            | Some (index, page) when page.IsEmpty ->
                {
                    Length = length
                    Reservation = contents.Reservation
                    Pages = Map.remove index contents.Pages
                    Held = contents.Held - 1L
                }
            | _ -> contents
        elif length > contents.Length then
            {
                Length = length
                Reservation = contents.Reservation
                Pages = extendedPages length contents
                Held = contents.Held
            }
        else

        // The first page wholly past the new end.
        let firstGone = (length + pageSize64 - 1L) / pageSize64

        // Removed from the top down, each removal copying a path of the map,
        // until as many have gone as could be kept: no more than `firstGone`
        // pages can be. From there a map built of the pages kept, read in
        // ascending order up to `firstGone`, is cheaper, so the cost is in
        // whichever of the two is smaller.
        let rec drop
            (pages : Map<int64, ReadOnlyMemory<byte>>)
            (removed : int64)
            : Map<int64, ReadOnlyMemory<byte>> * int64
            =
            if pages.IsEmpty then
                pages, 0L
            else
                let index, _ = Map.maxKeyValue pages

                if index < firstGone then
                    pages, contents.Held - removed
                elif removed >= firstGone then
                    contents.Pages
                    |> Seq.takeWhile (fun (KeyValue (index, _)) -> index < firstGone)
                    |> Seq.fold
                        (fun (kept, held) (KeyValue (index, page)) -> Map.add index page kept, held + 1L)
                        (Map.empty, 0L)
                else
                    drop (Map.remove index pages) (removed + 1L)

        let shortened =
            let pages, held = drop contents.Pages 0L

            {
                Length = length
                Reservation = contents.Reservation
                Pages = pages
                Held = held
            }

        match finalPage shortened with
        | None -> shortened
        | Some (index, page) ->
            { shortened with
                Pages = Map.add index (resized length index page) shortened.Pages
            }

    /// The file after truncation to `length` bytes: shortening discards the
    /// bytes past `length`, and lengthening leaves a hole.
    let internal truncate (length : int64) (contents : FileContents) : FileContents =
        let after = truncated length contents

        match contents.Reservation with
        | FileReservation.Unreserved -> after
        | FileReservation.Pages _ when length > contents.Length -> after
        // Measured on tmpfs (`docs/probes/fallocate`, section H): what lies wholly
        // past the new end goes, though the length stays the same.
        | FileReservation.Pages (count, _) ->
            let firstGone = (length + pageSize64 - 1L) / pageSize64

            if count <= firstGone then
                after
            else
                { after with
                    // Every page the file still holds is before `firstGone`.
                    Reservation = reservation firstGone after.Held after.Pages
                }
        // Measured on APFS: all of it goes when a file of some bytes is emptied,
        // and an empty file keeps it.
        | FileReservation.Untracked when length = 0L -> after
        | FileReservation.Untracked ->
            { after with
                Reservation = FileReservation.Unreserved
            }

    // The file after a write whose copy faulted has allocated the page
    // holding `offset`, which must be at most the file's length: a zeroed
    // page, empty if it starts at the end of the file. The bytes the file
    // holds do not change.
    let internal allocatePage (offset : int64) (contents : FileContents) : FileContents =
        if offset < 0L || offset > contents.Length then
            invalidArg
                (nameof offset)
                $"FileContents.allocatePage: offset %d{offset} is outside a file %d{contents.Length} bytes long."

        let index = offset / pageSize64

        if contents.Pages.ContainsKey index then
            contents
        else
            let pages =
                Map.add
                    index
                    (ReadOnlyMemory<byte> (Array.zeroCreate<byte> (pageLength contents.Length index)))
                    contents.Pages

            { contents with
                Pages = pages
                Held = contents.Held + 1L
                Reservation =
                    match contents.Reservation with
                    | FileReservation.Pages (count, written) when index < count ->
                        reservation count (written + 1L) pages
                    | unchanged -> unchanged
            }

    /// The file with storage for its first `length` bytes, which must be
    /// positive, whether or not it is that long. The bytes it holds do not
    /// change.
    let internal reserve (length : int64) (contents : FileContents) : FileContents =
        if length <= 0L then
            invalidArg (nameof length) $"FileContents.reserve: %d{length} bytes are not storage to reserve."

        // Rounded up without the sum's overflowing.
        let wanted = (length - 1L) / pageSize64 + 1L

        let count, written =
            match contents.Reservation with
            | FileReservation.Unreserved -> 0L, 0L
            | FileReservation.Pages (count, written) -> count, written
            | FileReservation.Untracked ->
                failwith
                    "FileContents.reserve: the file has storage reserved by a filesystem that does not say how much, and no filesystem both says and does not (this is a bug in this library)."

        if wanted <= count then
            contents
        else

        let newlyWithin =
            contents.Pages
            |> Seq.takeWhile (fun (KeyValue (index, _)) -> index < wanted)
            |> Seq.filter (fun (KeyValue (index, _)) -> count <= index)
            |> Seq.length

        { contents with
            Reservation = reservation wanted (written + int64 newlyWithin) contents.Pages
        }

    /// The file with some storage reserved, on a filesystem that does not say how
    /// much a file has.
    let internal reserveUntracked (contents : FileContents) : FileContents =
        if contents.Length > 0L then
            contents
        else
            { contents with
                Reservation = FileReservation.Untracked
            }

    /// Whether the file is known to have storage it was given ahead of its bytes.
    /// On a filesystem that does not say how much a file has, that is known only
    /// of a file of no bytes.
    let internal isReserved (contents : FileContents) : bool =
        contents.Reservation <> FileReservation.Unreserved

    /// The file as a clone of it leaves it on such a filesystem, and as the clone
    /// is: with nothing reserved.
    let internal released (contents : FileContents) : FileContents =
        { contents with
            Reservation = FileReservation.Unreserved
        }

    // How many pages the file has storage for: those that hold data rather than a
    // hole, and those reserved.
    let internal heldPageCount (contents : FileContents) : int64 =
        match contents.Reservation with
        | FileReservation.Unreserved
        | FileReservation.Untracked -> contents.Held
        | FileReservation.Pages (count, written) -> contents.Held + count - written

    // Which pages hold data rather than a hole, in ascending order.
    let internal heldPages (contents : FileContents) : int64 list =
        contents.Pages |> Map.keys |> List.ofSeq

    // What is wrong with the representation, if anything is: every page must
    // start inside the file, or exactly at a page-aligned end, and be exactly
    // the length its index has, and `Held` must count the pages.
    let internal invariantViolation (contents : FileContents) : string option =
        if contents.Length < 0L then
            Some $"the length %d{contents.Length} is negative"
        elif contents.Held <> int64 contents.Pages.Count then
            Some $"the count of pages held is %d{contents.Held}, but %d{contents.Pages.Count} are"
        elif
            match contents.Reservation with
            | FileReservation.Pages (count, written) ->
                count <= 0L
                || contents.Pages.ContainsKey (count - 1L)
                || written
                   <> (contents.Pages
                       |> Map.filter (fun index _ -> index < count)
                       |> Map.count
                       |> int64)
            | FileReservation.Untracked -> contents.Length > 0L
            | FileReservation.Unreserved -> false
        then
            Some
                $"the storage reserved is %A{contents.Reservation}, which a file %d{contents.Length} bytes long holding those pages cannot have"
        else
            contents.Pages
            |> Seq.tryPick (fun (KeyValue (index, page)) ->
                if index < 0L || index * pageSize64 > contents.Length then
                    Some $"page %d{index} is outside a file %d{contents.Length} bytes long"
                elif page.Length <> pageLength contents.Length index then
                    Some
                        $"page %d{index} is %d{page.Length} bytes, where a file %d{contents.Length} bytes long has %d{pageLength contents.Length index}"
                else
                    None
            )
