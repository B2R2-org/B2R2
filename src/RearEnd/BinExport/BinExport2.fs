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

/// Provides the messages of BinExport2, the format that BinDiff reads, along
/// with the way to write them. A message holds only the fields that B2R2
/// fills in, and writes them in the order of their numbers in binexport2.proto,
/// as the reference implementation does, leaving out a field that holds its
/// default value.
module internal B2R2.RearEnd.BinExport.BinExport2

open System

/// Represents what the binary is, and when it was exported.
type Meta =
  { /// The name of the binary file.
    ExecutableName: string
    /// The hash of the binary file, in hexadecimal.
    ExecutableId: string
    /// The name of the architecture, along with the word size.
    ArchitectureName: string
    /// The time of the export, in seconds since the Unix epoch.
    Timestamp: int64 }

/// Represents a node in the tree of an operand.
type Expression =
  { /// The kind of the node.
    Type: ExpressionType
    /// The text of the node, which is what every node but an integer has.
    Symbol: string option
    /// The value of an integer.
    Immediate: uint64 option
    /// The index of the parent node in the expressions, if any.
    ParentIndex: int option }

/// Represents the kind of a node in the tree of an operand.
and ExpressionType =
  /// A name, such as that of a function.
  | Symbol = 1
  /// An integer, which is the default.
  | ImmediateInt = 2
  /// A floating-point number.
  | ImmediateFloat = 3
  /// An operator, such as a plus or a comma.
  | Operator = 4
  /// A register.
  | Register = 5
  /// The size of what the children stand for, such as b4 for four bytes.
  | SizePrefix = 6
  /// A memory access to the address that the children compute.
  | Dereference = 7

/// Represents an operand, as the indices of its expressions, starting from the
/// root, in which every node comes before its children.
type Operand =
  { /// The indices of the expressions of the operand.
    ExpressionIndices: int[] }

/// Represents an instruction.
type Instruction =
  { /// The address, which a reader works out from the instruction before when
    /// that one runs into this one.
    Address: uint64 option
    /// The addresses that the instruction calls.
    CallTargets: uint64[]
    /// The index of the mnemonic.
    MnemonicIndex: int
    /// The indices of the operands.
    OperandIndices: int[]
    /// The bytes of the instruction.
    RawBytes: byte[] }

/// Represents a basic block, as the ranges of its instructions.
type BasicBlock =
  { /// The ranges of the indices of the instructions.
    InstructionRanges: IndexRange[] }

/// Represents a range of instruction indices.
and IndexRange =
  { /// The first index.
    Begin: int
    /// The index past the last one.
    End: int }

/// Represents the control flow graph of a function.
type FlowGraph =
  { /// The indices of the basic blocks.
    BasicBlockIndices: int[]
    /// The index of the basic block that the function enters at.
    EntryBasicBlockIndex: int
    /// The edges between the basic blocks.
    Edges: FlowGraphEdge[] }

/// Represents an edge of a control flow graph.
and FlowGraphEdge =
  { /// The index of the basic block that the edge leaves.
    SourceBlock: int
    /// The index of the basic block that the edge enters.
    TargetBlock: int
    /// The kind of the edge.
    Type: FlowGraphEdgeType
    /// Whether the edge goes back to a block that dominates its source.
    IsBackEdge: bool }

/// Represents the kind of an edge of a control flow graph.
and FlowGraphEdgeType =
  /// The edge that a conditional branch takes.
  | ConditionTrue = 1
  /// The edge that a conditional branch falls through to.
  | ConditionFalse = 2
  /// The only edge of a block, which is the default.
  | Unconditional = 3
  /// An edge of a jump table.
  | Switch = 4

/// Represents the call graph, whose vertices go by the address of a function.
type CallGraph =
  { /// The functions, sorted by address.
    Vertices: CallGraphVertex[]
    /// The calls between the functions.
    Edges: CallGraphEdge[] }

/// Represents a function in the call graph.
and CallGraphVertex =
  { /// The entry point.
    Address: uint64
    /// The kind of the function.
    Type: CallGraphVertexType
    /// The name, as the binary has it.
    MangledName: string option
    /// The demangled name, if that differs.
    DemangledName: string option }

/// Represents the kind of a function in the call graph.
and CallGraphVertexType =
  /// A function of the binary, which is the default.
  | Normal = 0
  /// A function of a library linked into the binary.
  | Library = 1
  /// A function that the binary imports.
  | Imported = 2
  /// A function that only jumps to another.
  | Thunk = 3
  /// What is not a function after all.
  | Invalid = 4

/// Represents a call in the call graph.
and CallGraphEdge =
  { /// The index of the vertex that calls.
    SourceVertex: int
    /// The index of the vertex called.
    TargetVertex: int }

/// Represents a section of the binary.
type Section =
  { /// The start address.
    Address: uint64
    /// The size in bytes.
    Size: uint64
    /// Whether the section is readable.
    IsReadable: bool
    /// Whether the section is writable.
    IsWritable: bool
    /// Whether the section is executable.
    IsExecutable: bool }

/// Represents an address in data that an instruction refers to.
type DataReference =
  { /// The index of the instruction.
    InstructionIndex: int
    /// The address referred to.
    Address: uint64 }

/// Represents what a BinExport2 file holds, which the indices of one part
/// refer into another with.
type Export =
  { /// What the binary is.
    Meta: Meta
    /// The nodes of every operand tree, shared among operands.
    Expressions: Expression[]
    /// The operands, shared among instructions.
    Operands: Operand[]
    /// The mnemonics, shared among instructions.
    Mnemonics: string[]
    /// The instructions, shared among basic blocks.
    Instructions: Instruction[]
    /// The basic blocks, shared among functions.
    BasicBlocks: BasicBlock[]
    /// The control flow graph of every function with code.
    FlowGraphs: FlowGraph[]
    /// The call graph.
    CallGraph: CallGraph
    /// The sections.
    Sections: Section[]
    /// The data that instructions refer to.
    DataReferences: DataReference[] }

/// Returns an export that holds nothing but the given meta information.
let empty meta =
  { Meta = meta
    Expressions = [||]
    Operands = [||]
    Mnemonics = [||]
    Instructions = [||]
    BasicBlocks = [||]
    FlowGraphs = [||]
    CallGraph = { Vertices = [||]; Edges = [||] }
    Sections = [||]
    DataReferences = [||] }

let private writeMeta (w: ProtobufWriter) meta =
  w.WriteString(1, meta.ExecutableName)
  w.WriteString(2, meta.ExecutableId)
  w.WriteString(3, meta.ArchitectureName)
  w.WriteInt64(4, meta.Timestamp)

let private writeExpression (w: ProtobufWriter) (expr: Expression) =
  if expr.Type <> ExpressionType.ImmediateInt then
    w.WriteInt32(1, int expr.Type)
  else
    ()
  expr.Symbol |> Option.iter (fun symbol -> w.WriteString(2, symbol))
  expr.Immediate |> Option.iter (fun imm -> w.WriteUInt64(3, imm))
  expr.ParentIndex |> Option.iter (fun idx -> w.WriteInt32(4, idx))

let private writeOperand (w: ProtobufWriter) operand =
  for idx in operand.ExpressionIndices do w.WriteInt32(1, idx)

let private writeInstruction (w: ProtobufWriter) (ins: Instruction) =
  ins.Address |> Option.iter (fun addr -> w.WriteUInt64(1, addr))
  for target in ins.CallTargets do w.WriteUInt64(2, target)
  if ins.MnemonicIndex <> 0 then w.WriteInt32(3, ins.MnemonicIndex) else ()
  for idx in ins.OperandIndices do w.WriteInt32(4, idx)
  w.WriteBytes(5, ReadOnlySpan ins.RawBytes)

let private writeIndexRange (w: ProtobufWriter) range =
  w.WriteInt32(1, range.Begin)
  if range.End <> range.Begin + 1 then w.WriteInt32(2, range.End) else ()

let private writeBasicBlock (w: ProtobufWriter) bbl =
  for range in bbl.InstructionRanges do
    w.WriteMessage(1, fun m -> writeIndexRange m range)

let private writeFlowGraphEdge (w: ProtobufWriter) (edge: FlowGraphEdge) =
  w.WriteInt32(1, edge.SourceBlock)
  w.WriteInt32(2, edge.TargetBlock)
  if edge.Type <> FlowGraphEdgeType.Unconditional then
    w.WriteInt32(3, int edge.Type)
  else
    ()
  if edge.IsBackEdge then w.WriteBool(4, true) else ()

let private writeFlowGraph (w: ProtobufWriter) flowGraph =
  for idx in flowGraph.BasicBlockIndices do w.WriteInt32(1, idx)
  for edge in flowGraph.Edges do
    w.WriteMessage(2, fun m -> writeFlowGraphEdge m edge)
  w.WriteInt32(3, flowGraph.EntryBasicBlockIndex)

let private writeCallGraphVertex (w: ProtobufWriter) (v: CallGraphVertex) =
  w.WriteUInt64(1, v.Address)
  if v.Type <> CallGraphVertexType.Normal then
    w.WriteInt32(2, int v.Type)
  else
    ()
  v.MangledName |> Option.iter (fun name -> w.WriteString(3, name))
  v.DemangledName |> Option.iter (fun name -> w.WriteString(4, name))

let private writeCallGraphEdge (w: ProtobufWriter) edge =
  w.WriteInt32(1, edge.SourceVertex)
  w.WriteInt32(2, edge.TargetVertex)

let private writeCallGraph (w: ProtobufWriter) callGraph =
  for v in callGraph.Vertices do
    w.WriteMessage(1, fun m -> writeCallGraphVertex m v)
  for edge in callGraph.Edges do
    w.WriteMessage(2, fun m -> writeCallGraphEdge m edge)

let private writeSection (w: ProtobufWriter) (section: Section) =
  w.WriteUInt64(1, section.Address)
  w.WriteUInt64(2, section.Size)
  w.WriteBool(3, section.IsReadable)
  w.WriteBool(4, section.IsWritable)
  w.WriteBool(5, section.IsExecutable)

let private writeDataReference (w: ProtobufWriter) (dataRef: DataReference) =
  w.WriteInt32(1, dataRef.InstructionIndex)
  w.WriteUInt64(2, dataRef.Address)

/// Writes the given export with the given writer. The call graph goes in even
/// when it is empty, as the reference implementation always writes one.
let write (w: ProtobufWriter) export =
  w.WriteMessage(1, fun m -> writeMeta m export.Meta)
  for expr in export.Expressions do
    w.WriteMessage(2, fun m -> writeExpression m expr)
  for operand in export.Operands do
    w.WriteMessage(3, fun m -> writeOperand m operand)
  for mnemonic in export.Mnemonics do
    w.WriteMessage(4, fun m -> m.WriteString(1, mnemonic))
  for ins in export.Instructions do
    w.WriteMessage(5, fun m -> writeInstruction m ins)
  for bbl in export.BasicBlocks do
    w.WriteMessage(6, fun m -> writeBasicBlock m bbl)
  for flowGraph in export.FlowGraphs do
    w.WriteMessage(7, fun m -> writeFlowGraph m flowGraph)
  w.WriteMessage(8, fun m -> writeCallGraph m export.CallGraph)
  for section in export.Sections do
    w.WriteMessage(13, fun m -> writeSection m section)
  for dataRef in export.DataReferences do
    w.WriteMessage(15, fun m -> writeDataReference m dataRef)
