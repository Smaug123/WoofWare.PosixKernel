namespace WoofWare.PosixKernel.Test

open System
open System.Reflection
open FsUnitTyped
open Microsoft.FSharp.Reflection
open NUnit.Framework
open WoofWare.PosixKernel

/// Every union in the library with more than one case carries `[<RequireQualifiedAccess>]`, so that
/// a case is always named with its union: a bare case name in a pattern can otherwise bind a
/// variable, or resolve to a case of whichever union was opened last.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestUnionsRequireQualifiedAccess =

    let private flags : BindingFlags = BindingFlags.Public ||| BindingFlags.NonPublic

    /// The library's unions, without the classes the compiler makes for their cases.
    let private unions : Lazy<Type list> =
        lazy
            typeof<UnmodelledException>.Assembly.GetTypes ()
            |> Array.filter (fun t ->
                let isCaseClass = not (isNull t.BaseType) && FSharpType.IsUnion (t.BaseType, flags)
                FSharpType.IsUnion (t, flags) && not isCaseClass
            )
            |> List.ofArray

    [<Test>]
    let ``every union of several cases requires qualified access`` () : unit =
        // Not vacuous: the library declares hundreds of unions.
        unions.Value.Length |> shouldBeGreaterThan 200

        match
            unions.Value
            |> List.filter (fun t ->
                (FSharpType.GetUnionCases (t, flags)).Length > 1
                && not (t.IsDefined (typeof<RequireQualifiedAccessAttribute>, false))
            )
            |> List.map (fun t -> t.FullName)
            |> List.sort
        with
        | [] -> ()
        | unqualified ->
            Assert.Fail (
                "These unions of several cases do not carry [<RequireQualifiedAccess>]: "
                + String.Join (", ", unqualified)
                + ". Add it, and name each case with its union where it is used."
            )
