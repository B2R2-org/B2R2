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

namespace B2R2.RearEnd.BinExplore

open System
open System.Collections.Generic
open System.IO
open System.Threading
open B2R2
open B2R2.Logging
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Represents a command message that can be sent to the arbiter.
type private ArbiterCommand<'FnCtx, 'GlCtx> =
  | Command of Action * AsyncReplyChannel<ReplyMsg<'FnCtx, 'GlCtx>>
  | BinaryLoaded of BinaryTarget * CancellationTokenSource
                  * Result<BinaryBrew<'FnCtx, 'GlCtx>, string>

and private Action =
  /// Opens a binary or selects the existing one of the given target.
  | OpenBinaryFile of BinaryTarget * Guid
  /// Cancels one pending request without affecting other callers.
  | CancelBinaryLoad of Guid
  /// Gets a binary brew instance by the given target. If the given target is
  /// None, it returns the current binary brew instance.
  | GetBinaryBrew of BinaryTarget option
  /// Gets a binary by identity without changing the current selection.
  | GetBinaryByID of BinaryID
  /// Gets the opened binaries and current selection atomically.
  | GetSessionSnapshot
  /// Selects the binary used by current-binary commands.
  | SelectBinary of BinaryID
  /// Gets the collection of the cross references of the binary of the given
  /// identity, or of the current binary if none is given, which starts on the
  /// first request.
  | GetCrossReferences of BinaryID option
  /// Logs a string message to the arbiter's logger.
  | LogString of string
  /// Closes the current session.
  | CloseSession
  /// Terminates the arbiter and releases all resources.
  | Terminate

and private ReplyMsg<'FnCtx, 'GlCtx> =
  | Ack of Result<unit, string>
  | ReplyOpenedBinary of Result<BinaryInfo, string>
  | ReplyBinaryBrew of BinaryBrew<'FnCtx, 'GlCtx> option
  | ReplySessionSnapshot of SessionSnapshot
  | ReplyCancelled of bool
  | ReplyCrossReferences of Result<CrossReferenceJob, string>

and private PendingLoad<'FnCtx, 'GlCtx> =
  { Cancellation: CancellationTokenSource
    Channels: Dictionary<Guid, AsyncReplyChannel<ReplyMsg<'FnCtx, 'GlCtx>>> }

/// Represents an arbiter that manages AnalysisSession instances.
type Arbiter<'FnCtx, 'GlCtx>
  public(brewLoader: IBrewLoadable<'FnCtx, 'GlCtx>, logFile) =

  let logger =
    match logFile with
    | Some path -> new FilePrinter(path) :> IPrinter
    | None -> new ConsoleNullPrinter() :> IPrinter

  let ok = Ack(Ok())

  let mutable session = AnalysisSession<'FnCtx, 'GlCtx>(brewLoader)

  let pending =
    Dictionary<BinaryTarget, PendingLoad<'FnCtx, 'GlCtx>>(BinaryTarget.comparer)

  let failPending () =
    for load in pending.Values do
      load.Cancellation.Cancel()
      for channel in load.Channels.Values do
        channel.Reply(ReplyOpenedBinary(Error "Session closed."))
    pending.Clear()

  let loadBinary inbox target (source: CancellationTokenSource) =
    Async.Start(async {
      let result =
        try
          source.Token.ThrowIfCancellationRequested()
          let brew = brewLoader.LoadBrew(target, source.Token)
          source.Token.ThrowIfCancellationRequested()
          Ok brew
        with e ->
          Error e.Message
      (inbox: MailboxProcessor<_>).Post(BinaryLoaded(target, source, result))
    })

  let openBinary inbox (target, requestID) channel =
    let channel: AsyncReplyChannel<ReplyMsg<_, _>> = channel
    try
      let target = { target with Path = Path.GetFullPath target.Path }
      match session.TryFindInfo(target) with
      | Some info ->
        session.SelectBinary(info.BinaryID) |> ignore
        channel.Reply(ReplyOpenedBinary(Ok info))
      | None ->
        match pending.TryGetValue target with
        | true, load ->
          load.Channels[requestID] <- channel
        | false, _ ->
          let source = new CancellationTokenSource()
          let channels = Dictionary()
          channels[requestID] <- channel
          pending[target] <- { Cancellation = source; Channels = channels }
          loadBinary inbox target source
    with e ->
      channel.Reply(ReplyOpenedBinary(Error e.Message))

  let registerBinary target source result =
    match pending.TryGetValue target with
    | true, load when obj.ReferenceEquals(load.Cancellation, source) ->
      pending.Remove target |> ignore
      let result =
        result |> Result.map (fun brew -> session.RegisterBinary(target, brew))
      for channel in load.Channels.Values do
        channel.Reply(ReplyOpenedBinary result)
    | _ ->
      ()
    (source: CancellationTokenSource).Dispose()

  let cancelLoad requestID =
    let entry =
      pending |> Seq.tryFind (fun e -> e.Value.Channels.ContainsKey requestID)
    match entry with
    | Some entry ->
      let load = entry.Value
      let channel = load.Channels[requestID]
      load.Channels.Remove requestID |> ignore
      channel.Reply(ReplyOpenedBinary(Error "Loading canceled."))
      if load.Channels.Count = 0 then
        pending.Remove entry.Key |> ignore
        load.Cancellation.Cancel()
      else
        ()
      true
    | None ->
      false

  let getCrossReferences id =
    match id |> Option.orElse session.Snapshot.CurrentBinaryID with
    | Some id -> session.GetCrossReferences(id)
    | None -> Error "No binary is currently loaded."

  let closeSession () =
    failPending ()
    session.CancelCrossReferences()
    session <- AnalysisSession<'FnCtx, 'GlCtx>(brewLoader)

  let mailbox =
    MailboxProcessor.Start(fun inbox ->
      let rec loop () =
        async {
          let! msg = inbox.Receive()
          match msg with
          | Command(OpenBinaryFile(target, requestID), ch) ->
            openBinary inbox (target, requestID) ch
          | Command(CancelBinaryLoad requestID, ch) ->
            ch.Reply(ReplyCancelled(cancelLoad requestID))
          | BinaryLoaded(target, source, result) ->
            registerBinary target source result
          | Command(GetBinaryBrew(None), ch) ->
            let brew = session.CurrentBinary
            ch.Reply(ReplyBinaryBrew brew)
          | Command(GetBinaryBrew(Some target), ch) ->
            let brew = session.TryFindBinary target
            ch.Reply(ReplyBinaryBrew brew)
          | Command(GetBinaryByID id, ch) ->
            ch.Reply(ReplyBinaryBrew(session.TryGetBinary(id)))
          | Command(GetSessionSnapshot, ch) ->
            ch.Reply(ReplySessionSnapshot session.Snapshot)
          | Command(SelectBinary id, ch) ->
            ch.Reply(Ack(session.SelectBinary(id)))
          | Command(GetCrossReferences id, ch) ->
            ch.Reply(ReplyCrossReferences(getCrossReferences id))
          | Command(LogString str, ch) ->
            logger.PrintLine str
            ch.Reply ok
          | Command(CloseSession, ch) ->
            closeSession ()
            ch.Reply ok
          | Command(Terminate, ch) ->
            closeSession ()
            logger.Dispose()
            ch.Reply ok
            return ()
          return! loop ()
        }
      loop ()
    )

  /// Tells what opening the file at the given path comes to, which for a
  /// universal binary may be a slice still to choose.
  member _.ResolveTarget(path) = brewLoader.Resolve path

  /// Reserves a load immediately, while keeping session queries responsive.
  member _.OpenBinaryAsync(target, ?requestID) =
    let requestID = defaultArg requestID (Guid.NewGuid())
    async {
      let! reply =
        mailbox.PostAndAsyncReply(fun ch ->
          Command(OpenBinaryFile(target, requestID), ch))
      match reply with
      | ReplyOpenedBinary(Ok info) ->
        printsn $"[*] Successfully opened {BinaryTarget.toString info.Target}"
        return Ok info
      | ReplyOpenedBinary(Error e) ->
        return Error e
      | _ ->
        return Terminator.fatalExit "Failed to open binary."
    } |> Async.StartImmediateAsTask

  /// Cancels a pending load, returning false if it has already completed.
  member _.CancelBinaryLoad(requestID) =
    let reply =
      mailbox.PostAndReply(fun ch -> Command(CancelBinaryLoad requestID, ch))
    match reply with
    | ReplyCancelled canceled -> canceled
    | _ -> Terminator.fatalExit "Failed to cancel binary loading."

  /// Opens and selects a binary, reusing an existing load of the same target.
  member this.OpenBinary(target) =
    this.OpenBinaryAsync(target).GetAwaiter().GetResult()

  member this.AddBinary(target) =
    this.OpenBinary(target) |> Result.map ignore

  /// Returns an immutable snapshot of the opened binaries and selection.
  member _.GetSessionSnapshot() =
    match mailbox.PostAndReply(fun ch -> Command(GetSessionSnapshot, ch)) with
    | ReplySessionSnapshot snapshot -> snapshot
    | _ -> Terminator.fatalExit "Failed to get session snapshot."

  /// Explicitly selects the binary used by current-binary commands.
  member _.SelectBinary(id) =
    match mailbox.PostAndReply(fun ch -> Command(SelectBinary id, ch)) with
    | Ack result -> result
    | _ -> Terminator.fatalExit "Failed to select binary."

  member _.GetBinaryBrew() =
    match mailbox.PostAndReply(fun ch -> Command(GetBinaryBrew None, ch)) with
    | ReplyBinaryBrew(Some brew) -> Ok brew
    | _ -> Error "Failed to get current binary brew."

  /// Looks up a binary by target without changing the current selection.
  member _.GetBinaryBrew(target: BinaryTarget) =
    let target = Some target
    match mailbox.PostAndReply(fun ch -> Command(GetBinaryBrew target, ch)) with
    | ReplyBinaryBrew(Some(brew)) -> Ok brew
    | _ -> Error $"Failed to get binary brew for ({target})"

  /// Looks up a binary by identity without changing the current selection.
  member _.GetBinaryBrew(id: BinaryID) =
    match mailbox.PostAndReply(fun ch -> Command(GetBinaryByID id, ch)) with
    | ReplyBinaryBrew(Some brew) -> Ok brew
    | _ -> Error $"Failed to get binary brew for ({id})"

  /// Returns the collection of the cross references of the current binary,
  /// which starts on the first request.
  member _.GetCrossReferences() =
    let request ch = Command(GetCrossReferences None, ch)
    match mailbox.PostAndReply request with
    | ReplyCrossReferences result -> result
    | _ -> Terminator.fatalExit "Failed to get cross references."

  /// Returns the collection of the cross references of the binary of the given
  /// identity, which starts on the first request.
  member _.GetCrossReferences(id: BinaryID) =
    let request ch = Command(GetCrossReferences(Some id), ch)
    match mailbox.PostAndReply request with
    | ReplyCrossReferences result -> result
    | _ -> Terminator.fatalExit "Failed to get cross references."

  /// Binds analysis queries to one binary independently of later selections.
  member this.ForBinary(id) =
    { new IBinarySource<'FnCtx, 'GlCtx> with
        member _.GetBinaryBrew() = this.GetBinaryBrew(id: BinaryID) }

  member _.LogString str =
    match mailbox.PostAndReply(fun ch -> Command(LogString str, ch)) with
    | Ack(Ok()) -> ()
    | _ -> Terminator.fatalExit "Failed to log message."

  member _.CloseSession() =
    match mailbox.PostAndReply(fun ch -> Command(CloseSession, ch)) with
    | Ack(Ok()) -> printsn "[*] Session closed."
    | _ -> Terminator.fatalExit "Failed to close session."

  member _.Terminate() =
    match mailbox.PostAndReply(fun ch -> Command(Terminate, ch)) with
    | Ack(Ok()) -> ()
    | _ -> Terminator.fatalExit "Failed to terminate."

  interface IBinarySource<'FnCtx, 'GlCtx> with
    member this.GetBinaryBrew() = this.GetBinaryBrew()
