namespace WoofWare.PosixKernel.Test

open System.IO
open System.Reflection
open System.Text.RegularExpressions

/// `WoofWare.PosixKernel/README.md`, which the test assembly embeds, read as
/// the tests that hold it to the library read it.
[<RequireQualifiedAccess>]
module internal Readme =

    /// The README's text.
    let text : Lazy<string> =
        lazy
            let assembly = Assembly.GetExecutingAssembly ()
            let name = "WoofWare.PosixKernel.Test.README.md"

            match assembly.GetManifestResourceStream name with
            | null -> failwith $"expected the README embedded as %s{name}"
            | stream ->
                use reader = new StreamReader (stream)
                reader.ReadToEnd ()

    let private fence : Regex =
        Regex (@"^```(\w*)\r?\n(.*?)^```\s*$", RegexOptions.Multiline ||| RegexOptions.Singleline)

    /// `text` without its fenced code blocks, whose backticks are not code spans.
    let prose (text : string) : string = fence.Replace (text, "")

    /// The F# code blocks of `text`, in order.
    let codeBlocks (text : string) : string list =
        [
            for m in fence.Matches text do
                if m.Groups.[1].Value = "fsharp" then
                    yield m.Groups.[2].Value
        ]

    let private codeSpan : Regex = Regex "`([^`\n]+)`"

    /// The contents of the code spans of `text`, in order.
    let codeSpans (text : string) : string list =
        [
            for m in codeSpan.Matches text do
                yield m.Groups.[1].Value
        ]
