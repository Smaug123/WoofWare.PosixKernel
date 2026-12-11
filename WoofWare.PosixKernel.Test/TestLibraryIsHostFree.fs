namespace WoofWare.PosixKernel.Test

open System
open System.IO
open System.Reflection
open System.Reflection.Metadata
open System.Reflection.PortableExecutable
open System.Runtime.Versioning
open FsUnitTyped
open NUnit.Framework
open WoofWare.PosixKernel

/// The library's compiled assembly makes no host read, targets net8.0 and depends on nothing but
/// the framework and FSharp.Core. A replay must not depend on the machine that produced it, so
/// these are read off the assembly's metadata and the project files rather than trusted to review.
///
/// The host-read check denies by default: every type outside the library that it references must
/// be in `hostFreeTypes.txt`, and every member it calls outside the library and FSharp.Core in
/// `hostFreeMembers.txt`, whose entries were each reviewed as host-free; FSharp.Core's console
/// members are banned one by one. What it cannot see is a host fact copied in as a constant, or a
/// culture-sensitive overload of a listed member, since members are matched by name.
[<TestFixture>]
[<Parallelizable(ParallelScope.All)>]
module TestLibraryIsHostFree =

    /// Members of FSharp.Core that reach the host: the console, and `exit`, which ends the client's own
    /// process. (`hash` compiles to `Object.GetHashCode`, which hostFreeMembers.txt discusses.)
    let private bannedMembers : (string * string list) list =
        [
            "Microsoft.FSharp.Core.ExtraTopLevelOperators",
            [
                "PrintFormat"
                "PrintFormatLine"
                "PrintFormatToError"
                "PrintFormatLineToError"
            ]
            "Microsoft.FSharp.Core.PrintfModule",
            [
                "PrintFormat"
                "PrintFormatLine"
                "PrintFormatToError"
                "PrintFormatLineToError"
            ]
            "Microsoft.FSharp.Core.Operators", [ "ConsoleIn" ; "ConsoleOut" ; "ConsoleError" ; "Exit" ]
        ]

    /// The assemblies the library may reference: each in .NET 8's shared framework, or FSharp.Core.
    let private allowedAssemblies : Set<string> =
        set
            [
                "FSharp.Core"
                "netstandard"
                "System.Collections"
                "System.Collections.Immutable"
                "System.Memory"
                "System.Runtime"
                "System.Runtime.Numerics"
                "System.Text.Encoding.Extensions"
                "System.Threading"
            ]

    let private library () : Assembly = typeof<UnmodelledException>.Assembly

    let private embedded (name : string) : Stream =
        match Assembly.GetExecutingAssembly().GetManifestResourceStream name with
        | null -> failwith $"the test assembly embeds no resource %s{name}; see WoofWare.PosixKernel.Test.fsproj"
        | stream -> stream

    let private allowlist (name : string) : Set<string> =
        use reader = new StreamReader (embedded name)

        reader.ReadToEnd().Split '\n'
        |> Array.map _.Trim()
        |> Array.filter (fun line -> line <> "" && not (line.StartsWith '#'))
        |> Set.ofArray

    let private allowedTypes : Lazy<Set<string>> =
        lazy allowlist "WoofWare.PosixKernel.Test.hostFreeTypes.txt"

    let private allowedMembers : Lazy<Set<string>> =
        lazy allowlist "WoofWare.PosixKernel.Test.hostFreeMembers.txt"

    let rec private typeName (reader : MetadataReader) (handle : TypeReferenceHandle) : string =
        let reference = reader.GetTypeReference handle

        match reference.ResolutionScope.Kind with
        | HandleKind.TypeReference ->
            typeName reader (TypeReferenceHandle.op_Explicit reference.ResolutionScope)
            + "+"
            + reader.GetString reference.Name
        | _ -> reader.GetString reference.Namespace + "." + reader.GetString reference.Name

    /// What the assembly at `path` reaches outside its own namespace `own`: the types it references,
    /// each member it references on a type, and the methods it imports from native libraries.
    let private externalReach (own : string) (path : string) : string list * (string * string) list * string list =
        use pe = new PEReader (File.OpenRead path)
        let reader = pe.GetMetadataReader ()

        let types =
            [
                for handle in reader.TypeReferences do
                    let name = typeName reader handle

                    if not (name.StartsWith (own + ".", StringComparison.Ordinal)) then
                        yield name
            ]
            |> List.distinct

        let members =
            [
                for handle in reader.MemberReferences do
                    let reference = reader.GetMemberReference handle

                    // A member of a generic type's instantiation hangs off a type specification, which
                    // names the generic type it instantiates.
                    let owner =
                        match reference.Parent.Kind with
                        | HandleKind.TypeReference -> Some (TypeReferenceHandle.op_Explicit reference.Parent)
                        | HandleKind.TypeSpecification ->
                            let specification =
                                reader.GetTypeSpecification (TypeSpecificationHandle.op_Explicit reference.Parent)

                            let mutable blob = reader.GetBlobReader specification.Signature

                            if blob.ReadSignatureTypeCode () = SignatureTypeCode.GenericTypeInstance then
                                blob.ReadSignatureTypeCode () |> ignore
                                let generic = blob.ReadTypeHandle ()

                                if generic.Kind = HandleKind.TypeReference then
                                    Some (TypeReferenceHandle.op_Explicit generic)
                                else
                                    None
                            else
                                None
                        | _ -> None

                    match owner with
                    | Some owner -> yield typeName reader owner, reader.GetString reference.Name
                    | None -> ()
            ]
            |> List.distinct

        let imports =
            [
                for handle in reader.MethodDefinitions do
                    let definition = reader.GetMethodDefinition handle

                    if definition.Attributes.HasFlag MethodAttributes.PinvokeImpl then
                        yield reader.GetString definition.Name
            ]

        types, members, imports

    /// The types `types` names that the allowlist does not, and the members `members` names that
    /// are banned or not among those reviewed.
    let private hostReads (types : string list) (members : (string * string) list) : string list * string list =
        let unreviewed =
            types |> List.filter (fun t -> not (allowedTypes.Value.Contains t)) |> List.sort

        let banned =
            members
            |> List.filter (fun (owner, name) ->
                let unreviewed =
                    not (owner.StartsWith ("Microsoft.FSharp.", StringComparison.Ordinal))
                    && not (allowedMembers.Value.Contains $"%s{owner}::%s{name}")

                let banned =
                    bannedMembers
                    |> List.exists (fun (t, names) -> t = owner && List.contains name names)

                unreviewed || banned
            )
            |> List.map (fun (owner, name) -> $"%s{owner}::%s{name}")
            |> List.sort

        unreviewed, banned

    [<Test>]
    let ``the library references only types reviewed as host-free`` () : unit =
        let types, members, _ = externalReach "WoofWare.PosixKernel" (library ()).Location
        let unreviewed, banned = hostReads types members

        if not unreviewed.IsEmpty then
            Assert.Fail (
                "The library references types outside it that hostFreeTypes.txt does not list: "
                + String.Join (", ", unreviewed)
                + ". If nothing the library calls on one depends on the host, add it there; otherwise, model the fact as data."
            )

        if not banned.IsEmpty then
            Assert.Fail (
                "The library calls members outside it that hostFreeMembers.txt does not list, or FSharp.Core members that reach the host: "
                + String.Join (", ", banned)
                + ". If nothing about the host (its clock, environment, files, console, newline, time zone or culture) decides what one answers, add it there; otherwise, model the fact as data."
            )

    [<Test>]
    let ``the library imports nothing from a native library`` () : unit =
        let _, _, imports = externalReach "WoofWare.PosixKernel" (library ()).Location
        imports |> shouldEqual []

    [<Test>]
    let ``the check sees the host reads the test assembly makes`` () : unit =
        // The tests measure the host on purpose, so finding nothing here would mean the check is
        // blind, not that the library is clean.
        let types, members, imports =
            externalReach "WoofWare.PosixKernel" (Assembly.GetExecutingAssembly ()).Location

        let unreviewed, banned = hostReads types members
        unreviewed |> shouldContain "System.Environment"
        unreviewed |> shouldContain "System.IO.File"

        banned |> shouldContain "System.DateTime::get_UtcNow"

        imports |> shouldNotEqual []

    [<Test>]
    let ``the library targets net8.0`` () : unit =
        // Consumers on .NET 8 must be able to load it; see the library's .fsproj.
        let attribute = (library ()).GetCustomAttribute<TargetFrameworkAttribute> ()
        attribute.FrameworkName |> shouldEqual ".NETCoreApp,Version=v8.0"

    [<Test>]
    let ``the library references only assemblies .NET 8 ships and FSharp.Core`` () : unit =
        // An allowlist rather than "System.*": NuGet packages such as System.Reactive take such
        // names, and the test host's newer framework ships assemblies .NET 8's does not.
        (library ()).GetReferencedAssemblies ()
        |> Array.map _.Name
        |> Array.filter (fun name -> not (allowedAssemblies.Contains name))
        |> shouldEqual [||]

    [<Test>]
    let ``the library builds with no package reference but FSharp.Core and a private Nerdbank.GitVersioning``
        ()
        : unit
        =
        // A package reference becomes a consumer's dependency unless its assets are private,
        // whether or not the compiled assembly uses it. The test project's build writes the
        // library's package references as MSBuild evaluates them, one `id|PrivateAssets` per line.
        // CI's pack job also checks the packed .nuspec, which is what consumers receive.
        use reader =
            new StreamReader (embedded "WoofWare.PosixKernel.Test.libraryPackageReferences.txt")

        let references =
            reader.ReadToEnd().Split '\n'
            |> Array.map _.Trim()
            |> Array.filter (fun line -> line <> "")
            |> List.ofArray

        references
        |> List.map (fun line -> line.Split('|').[0])
        |> shouldContain "FSharp.Core"

        references
        |> List.filter (fun line ->
            match line.Split '|' with
            | [| "FSharp.Core" ; _ |] -> false
            | [| "Nerdbank.GitVersioning" ; privateAssets |] -> privateAssets.Trim().ToLowerInvariant () <> "all"
            | _ -> true
        )
        |> shouldEqual []
