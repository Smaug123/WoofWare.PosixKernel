namespace WoofWare.PosixKernel.Test

open System.Collections.Generic
open FsCheck
open FsCheck.FSharp

/// How many times a property reached each label over the fixed sample that
/// `CoverageSample.check` draws.
[<Sealed>]
type Coverage<'label when 'label : equality> internal () =
    let counts = Dictionary<'label, int> ()

    member internal _.Hit (label : 'label) : unit =
        match counts.TryGetValue label with
        | true, n -> counts.[label] <- n + 1
        | false, _ -> counts.[label] <- 1

    /// How many times the fixed sample reached `label`: zero for a label it
    /// never reached.
    member _.Count (label : 'label) : int =
        match counts.TryGetValue label with
        | true, n -> n
        | false, _ -> 0

    /// Every label the fixed sample reached, each with its count.
    member _.Reached : ('label * int) list =
        counts |> Seq.map (fun kv -> kv.Key, kv.Value) |> List.ofSeq

/// Checking a property whose test also asserts coverage: that its cases reach
/// each of some labels, or reach it often enough.
///
/// Such an assertion is a claim about the generator, and counted over fresh
/// cases it fails now and then by chance. So `check` counts over a fixed
/// sample, the same cases on every run, and then checks the property over as
/// many fresh cases, counting nothing. A floor asserted over the `Coverage` it
/// returns holds on every run or fails on every run, and a change to the
/// generator that loses a label fails on its own PR.
///
/// A label the fixed sample reaches only a few times can be lost by any
/// change that reshuffles the sample. Make it common rather than look for
/// another sample: for instance, begin some cases with a fixed opening that
/// reaches it.
[<RequireQualifiedAccess>]
module CoverageSample =

    /// The seed every fixed sample is replayed from. It is not a parameter, so
    /// that a lost label is fixed in the generator rather than by a seed that
    /// happens to reach it.
    let private seed : Rnd = Rnd 20261010UL

    /// Checks `property` over `config.MaxTest` cases replayed from a fixed
    /// seed, giving it a `cover` that counts into the `Coverage` this returns;
    /// then over `config.MaxTest` fresh cases, giving it a `cover` that counts
    /// nothing. `config` must not already replay a seed, and must run one case
    /// at a time.
    let checkProperty<'label when 'label : equality>
        (config : Config)
        (property : ('label -> unit) -> Property)
        : Coverage<'label>
        =
        if config.Replay.IsSome then
            failwith
                "CoverageSample.checkProperty: the config already replays a seed, but the fixed sample's seed is CoverageSample's own"

        // NUnit already runs these tests in parallel on the thread pool, and
        // four cases at a time in each of them makes the PosixKernel suite
        // about 40% slower (measured), not faster.
        if config.ParallelRunConfig.IsSome then
            failwith
                "CoverageSample.checkProperty: the config runs cases in parallel, which slows the suite these tests run in"

        let coverage = Coverage<'label> ()

        Check.One (
            config.WithReplay (
                Some
                    {
                        Rnd = seed
                        Size = None
                    }
            ),
            property coverage.Hit
        )

        for label, count in coverage.Reached |> List.sortBy (fun (label, _) -> sprintf "%A" label) do
            System.Console.WriteLine $"fixed sample reached %A{label} %d{count} times"

        Check.One (config, property ignore)
        coverage

    /// Calls `record` with the index and the case of each case of the fixed
    /// sample `generator` generates for a `config` of `count` tests whose index
    /// is at least `first` and less than `stop`, in the order they are drawn.
    /// The fixed sample is the cases `check` counts coverage over for
    /// `Config.QuickThrowOnFailure.WithMaxTest count` and `Arb.fromGen
    /// generator`, indexed from 0 in the order drawn; this draws every one of
    /// them, and does nothing with those outside the range. It takes a
    /// generator rather than an `Arbitrary` because it shrinks nothing: a
    /// shrink candidate is not a case of the fixed sample.
    ///
    /// An exception from `record` fails the check with a message that names
    /// the case's index, and FsCheck's account of the size and seed it drew
    /// the case from.
    let replayRange<'a>
        (count : int)
        (first : int)
        (stop : int)
        (generator : Gen<'a>)
        (record : int -> 'a -> unit)
        : unit
        =
        // FsCheck takes `WithMaxTest 0` to mean no limit, not no cases.
        if count < 1 then
            failwith $"CoverageSample.replayRange: a fixed sample has at least one case, not %d{count}"

        if first < 0 || stop < first || count < stop then
            failwith $"CoverageSample.replayRange: [%d{first}, %d{stop}) is not a range of %d{count} cases"

        let config =
            Config.QuickThrowOnFailure
                .WithMaxTest(count)
                .WithReplay (
                    Some
                        {
                            Rnd = seed
                            Size = None
                        }
                )

        let drawn = ref 0

        let property (case : 'a) : unit =
            let index = drawn.Value
            drawn.Value <- index + 1

            if first <= index && index < stop then
                try
                    record index case
                with e ->
                    raise (exn ($"case %d{index} of the fixed sample of %d{count} failed: %s{e.Message}", e))

        Check.One (config, Prop.forAll (Arb.fromGen generator) property)

        if drawn.Value <> count then
            failwith $"CoverageSample.replayRange: drew %d{drawn.Value} cases, not %d{count}"

    /// `checkProperty` over the cases `arbitrary` generates.
    let check<'a, 'label, 'testable when 'label : equality>
        (config : Config)
        (arbitrary : Arbitrary<'a>)
        (property : ('label -> unit) -> 'a -> 'testable)
        : Coverage<'label>
        =
        checkProperty config (fun cover -> Prop.forAll arbitrary (property cover))
