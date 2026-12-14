(*
  B2R2 - the Next-Generation Reversing Platform

  Copyright (c) SoftSec Lab. @ KAIST, since 2016

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
*)

namespace B2R2.RearEnd.BinExport

open B2R2
open B2R2.FsOptParse
open B2R2.RearEnd.Utils

/// Represents the command line options of binexport.
type BinExportOpts =
  { /// The ISA of a raw binary, or of the slice to take of a universal one.
    ISA: ISA
    /// The path of the export, if not beside the binary.
    Output: string option
    /// Verbosity.
    Verbose: bool }
with
  interface IVerboseOption with
    member this.IsVerbose with get() = this.Verbose

  static member Default =
    { ISA = ISA(Architecture.Intel, WordSize.Bit64)
      Output = None
      Verbose = false }

  static member Spec =
    [ Opt(descr = ColoredString().Append(NoColor, "[")
                                 .Append(DarkCyan, "General Options")
                                 .Append(NoColor, "]"),
          descrPrinter = printcn,
          dummy = true)
      Opt(descr = noCol "", dummy = true)
      Opt(descr = noCol "Show this usage",
          short = "-h",
          long = "--help",
          help = true)
      Opt(descr = noCol "Verbose mode",
          short = "-v",
          long = "--verbose",
          callback = fun opts _ -> { opts with Verbose = true })
      Opt(descr = noCol "Specify <ISA> (e.g., x86) for raw or fat binaries",
          short = "-i",
          long = "--isa",
          extra = 1,
          callback = fun opts arg -> { opts with ISA = ISA arg[0] })
      Opt(descr = noCol "Specify output <file> (default: <binary>.BinExport)",
          short = "-o",
          long = "--output",
          extra = 1,
          callback = fun opts arg -> { opts with Output = Some arg[0] }) ]

and Opt = CmdOpt<BinExportOpts, ColoredString>
