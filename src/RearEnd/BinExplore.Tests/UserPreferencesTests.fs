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


namespace B2R2.RearEnd.BinExplore.Tests

open System
open System.IO
open System.Text.Json
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI

[<TestClass>]
type UserPreferencesTests() =
  /// Runs the given test on a preferences file of the given contents, in a
  /// directory of its own that is gone afterwards.
  static let withFile (contents: string) test =
    let dir = Path.Combine(Path.GetTempPath(), $"b2r2-{Guid.NewGuid():N}")
    let path = Path.Combine(dir, "preferences.json")
    Directory.CreateDirectory dir |> ignore
    try
      File.WriteAllText(path, contents)
      test path
    finally
      Directory.Delete(dir, true)

  /// Returns the JSON text of the named entry of the given file.
  static let entry path (name: string) =
    use doc = JsonDocument.Parse(File.ReadAllText path)
    doc.RootElement.GetProperty(name).GetRawText()

  (* Every version of BinExplore shares the one file, so what a version does
     not know of has to survive that version writing the file. *)
  [<TestMethod>]
  member _.``Entries this version does not read survive a write``() =
    let json = """{"recentBinaries":["/a"],"size":14,"pane":{"left":true}}"""
    withFile json (fun path ->
      UserPreferences.saveTheme path (Builtin Light)
      Assert.AreEqual<string>("""["/a"]""", entry path "recentBinaries")
      Assert.AreEqual<string>("\"light\"", entry path "theme")
      Assert.AreEqual<string>("14", entry path "size")
      Assert.AreEqual<string>("""{"left":true}""", entry path "pane"))

  [<TestMethod>]
  member _.``An unreadable entry is forgotten alone``() =
    withFile """{"recentBinaries":[1],"theme":"dark"}""" (fun path ->
      let preferences = UserPreferences.load path
      Assert.AreEqual<int>(0, preferences.RecentBinaries.Length)
      Assert.AreEqual(Some Dark, preferences.Theme))
    withFile """{"recentBinaries":["/a"],"theme":"blue"}""" (fun path ->
      let preferences = UserPreferences.load path
      Assert.AreEqual<int>(1, preferences.RecentBinaries.Length)
      Assert.AreEqual(None, preferences.Theme))

  [<TestMethod>]
  member _.``A malformed file holds no preferences``() =
    withFile "{" (fun path ->
      let preferences = UserPreferences.load path
      Assert.AreEqual<int>(0, preferences.RecentBinaries.Length)
      Assert.AreEqual(None, preferences.Theme))

  [<TestMethod>]
  member _.``A recorded binary is read back``() =
    withFile "{}" (fun path ->
      let file = Path.Combine(Path.GetDirectoryName path, "ls")
      let recent = { FilePath = file; SliceName = Some "arm64e" }
      UserPreferences.record path [ recent ] [] |> ignore
      let read = UserPreferences.load path |> UserPreferences.recentBinaries
      Assert.AreEqual<RecentBinary list>([ recent ], read))
