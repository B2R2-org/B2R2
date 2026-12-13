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

namespace B2R2.FrontEnd.BinFile

open System.Runtime.CompilerServices

[<assembly: InternalsVisibleTo("B2R2.FrontEnd.BinFile.Tests")>]
[<assembly: InternalsVisibleTo("B2R2.RearEnd.BinScan")>]
do ()

/// <namespacedoc>
///   <summary>
///   Contains APIs for working with the file format of a binary, allowing
///   access to the file metadata and structure.
///   </summary>
/// </namespacedoc>
///
/// <summary>
/// Raised when accessing an invalid address of a binary file.
/// </summary>
exception InvalidAddrReadException

/// Raised when an unexpected file format is detected.
exception InvalidFileFormatException

/// Raised when a section is not found.
exception SectionNotFoundException

/// Raised when writing to a part of a binary file that it does not have.
exception InvalidAddrWriteException

/// Raised when an edit is one that writing the file back out cannot carry out,
/// which the message names.
exception UnsupportedEditException of Message: string
