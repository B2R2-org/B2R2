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

[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.JsonAPI

open System
open System.Text.Json
open B2R2.Collections
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.DataFlow
open B2R2.RearEnd.Visualization

/// Represents whether a request was answered, as the status of an answer
/// tells.
type Status =
  | Success = 0
  | Failure = 1

/// Writes the answer to a request as an object of its status and of either
/// its result, which the given function writes, or the reason it failed.
let private answer writeResult (result: Result<_, string>) =
  JsonText.ofWriter (fun writer ->
    writer.WriteStartObject()
    match result with
    | Ok res ->
      writer.WriteNumber("status", int Status.Success)
      writer.WritePropertyName "result"
      writeResult writer res
    | Error e ->
      writer.WriteNumber("status", int Status.Failure)
      writer.WriteString("result", e)
    writer.WriteEndObject())

let private writeString (writer: Utf8JsonWriter) (s: string) =
  writer.WriteStringValue s

let private writeArray writeElem (writer: Utf8JsonWriter) (elems: seq<_>) =
  writer.WriteStartArray()
  for elem in elems do writeElem writer elem
  writer.WriteEndArray()

let getFilePath arbiter =
  API.getFilePath arbiter
  |> answer writeString

let inline private toDouble (s: string) defaultValue =
  try Convert.ToDouble(s) with _ -> defaultValue

/// Writes a laid-out graph as the object it is rather than as a string of its
/// JSON, which a client would have to parse a second time.
let private writeGraph (writer: Utf8JsonWriter) g =
  writer.WriteRawValue(JsonExport.toStr g)

let getDisasmCFG arbiter (functionString: string) cwString chString =
  let fnAddr = try Convert.ToUInt64(functionString, 16) with _ -> 0UL
  let cw = toDouble cwString Visualizer.CharWidth
  let ch = toDouble chString Visualizer.CharHeight
  API.getDisasmCFG arbiter fnAddr cw ch
  |> answer writeGraph

let getLowUIRCFG arbiter (functionString: string) cwString chString =
  let fnAddr = try Convert.ToUInt64(functionString, 16) with _ -> 0UL
  let cw = toDouble cwString Visualizer.CharWidth
  let ch = toDouble chString Visualizer.CharHeight
  API.getLowUIRCFG arbiter fnAddr cw ch
  |> answer writeGraph

let getSSACFG arbiter (functionString: string) cwString chString =
  let fnAddr = try Convert.ToUInt64(functionString, 16) with _ -> 0UL
  let cw = toDouble cwString Visualizer.CharWidth
  let ch = toDouble chString Visualizer.CharHeight
  API.getSSACFG arbiter fnAddr cw ch
  |> answer writeGraph

let getCallCFG arbiter =
  API.getCallCFG arbiter
  |> answer writeGraph

let private writeFunction (writer: Utf8JsonWriter) fn =
  writer.WriteStartObject()
  writer.WriteString("id", fn.FuncID)
  writer.WriteString("name", fn.FuncName)
  writer.WriteEndObject()

let getFunctions arbiter isInternal =
  API.getFunctions arbiter isInternal
  |> Result.map (Array.map (fun fn -> { FuncID = fn.ID; FuncName = fn.Name }))
  |> answer (writeArray writeFunction)

let getFileFormat arbiter =
  API.getFileFormat arbiter
  |> Result.map BinFile.FileFormat.toString
  |> answer writeString

let private writeBytes (writer: Utf8JsonWriter) (bytes: byte[]) =
  writer.WriteBase64StringValue(ReadOnlySpan bytes)

let getBytes arbiter addrString (sizeString: string) =
  let addr = try Convert.ToUInt64(addrString, 16) with _ -> 0UL
  let size = try Convert.ToInt32(sizeString) with _ -> 0
  API.getBytes arbiter addr size
  |> answer writeBytes

let private getVarNames (hdl: BinHandle) = function
  | Regular v ->
    hdl.RegisterFactory.GetRegisterIDAliases v
    |> Array.map (hdl.RegisterFactory.GetRegisterName)
  | _ ->
    [||]

let private writeVarPoint (writer: Utf8JsonWriter) vp =
  writer.WriteStartObject()
  writer.WriteNumber("addr", vp.VarAddr)
  writer.WritePropertyName "name"
  writeArray writeString writer vp.VarNames
  writer.WriteEndObject()

let getImmediateDataflowChain arbiter fnAddrString insAddrString register =
  let fnAddr = try Convert.ToUInt64(fnAddrString, 16) with _ -> 0UL
  let insAddr = try Convert.ToUInt64(insAddrString, 16) with _ -> 0UL
  API.getImmediateDataflowChain arbiter fnAddr insAddr register
  |> Result.bind (fun vps ->
    arbiter.GetBinaryBrew()
    |> Result.map (fun brew ->
      vps
      |> Array.map (fun vp ->
        { VarAddr = vp.ProgramPoint.Address
          VarNames = getVarNames brew.BinHandle vp.VarKind })))
  |> answer (writeArray writeVarPoint)

let private writeSection (writer: Utf8JsonWriter) section =
  writer.WriteStartObject()
  writer.WriteNumber("addr", section.SectionAddr)
  writer.WriteString("name", section.SectionName)
  writer.WriteEndObject()

let getSections arbiter =
  API.getSections arbiter
  |> Result.map (fun sections ->
    sections
    |> ImmutableArray.map (fun s ->
      { SectionName = s.Name; SectionAddr = s.Address }))
  |> answer (writeArray writeSection)

let private writeCrossReference (writer: Utf8JsonWriter) xref =
  writer.WriteStartObject()
  writer.WriteNumber("source", xref.Source)
  writer.WriteNumber("function", xref.FunctionEntry)
  writer.WriteNumber("target", xref.Target)
  writer.WriteString("kind", xref.Kind.ToString())
  writer.WriteEndObject()

/// Answers the cross references to the given address, or those from it if the
/// given direction is "from", once all of them have been collected.
let getCrossReferences (arbiter: Arbiter<_, _>) addrString direction =
  let addr = try Convert.ToUInt64(addrString, 16) with _ -> 0UL
  arbiter.GetCrossReferences()
  |> Result.map (fun job ->
    let xrefs = job.All.Result
    if direction = "from" then xrefs.From(addr) else xrefs.To(addr))
  |> answer (writeArray writeCrossReference)
