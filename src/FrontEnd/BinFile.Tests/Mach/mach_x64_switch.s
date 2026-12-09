## mach_x64_switch: x86-64 switches laid out the way clang lays them for
## Darwin, each table inline in __text right past the code of its function.
  .section __TEXT,__text,regular,pure_instructions
  .globl  _main
  .p2align 4, 0x90
_main:
  pushq   %rbp
  movq    %rsp, %rbp
  callq   _zero_pad
  callq   _trap_table
  callq   _trap_next
  callq   _overlap
  callq   _cond_tail
  popq    %rbp
  retq

## Three cases, then zero padding up to the next function: read on, the
## table holds entries of zero, which jump to the table itself. The first
## case lies 0x115 bytes before the table, so the table starts with eb fe,
## which decodes as a jump to itself.
  .p2align 4, 0x90
_zero_pad:
  cmpl    $2, %edi
  ja      LBB1_3
  movl    %edi, %eax
  leaq    LJTI1(%rip), %rcx
  movslq  (%rcx,%rax,4), %rax
  addq    %rcx, %rax
  jmpq    *%rax
LBB1_0:
  movl    $3, %eax
  retq
  .space  0x100, 0x90
LBB1_1:
  movl    $5, %eax
  retq
LBB1_2:
  movl    $7, %eax
  retq
LBB1_3:
  xorl    %eax, %eax
  retq
  .p2align 2, 0x90
LJTI1:
  .long   LBB1_0-LJTI1
  .long   LBB1_1-LJTI1
  .long   LBB1_2-LJTI1
  .p2align 4, 0x0

## An unreachable default traps at the end of the code, right before the
## table, so its entry leads to no case.
  .p2align 4, 0x90
_trap_table:
  movl    %edi, %eax
  leaq    LJTI2(%rip), %rcx
  movslq  (%rcx,%rax,4), %rax
  addq    %rcx, %rax
  jmpq    *%rax
LBB2_0:
  movl    $3, %eax
  retq
LBB2_1:
  movl    $5, %eax
  retq
LBB2_2:
  ud2
  .p2align 2, 0x90
LJTI2:
  .long   LBB2_0-LJTI2
  .long   LBB2_2-LJTI2
  .long   LBB2_1-LJTI2
  .p2align 4, 0x0

## The same with the table in __const, so the trap ends the function.
  .p2align 4, 0x90
_trap_next:
  movl    %edi, %eax
  leaq    _jt3(%rip), %rcx
  movslq  (%rcx,%rax,4), %rax
  addq    %rcx, %rax
  jmpq    *%rax
LBB3_0:
  movl    $3, %eax
  retq
LBB3_1:
  movl    $5, %eax
  retq
LBB3_2:
  ud2

## Two switches whose tables lie side by side. The second runs on what a
## call returns, from a function that calls this one back, so the recovery
## reads the first table on before it learns of the second. Read on past its
## two entries, the first table takes the first entry of the second for a
## third one, which leads to the last byte of the move at LBB4_6, right before
## LBB4_7, where the second case of the first switch goes, so the move decoded
## from there runs over it.
  .p2align 4, 0x90
_overlap:
  cmpl    $1, %edi
  ja      LBB4_9
  movl    %edi, %eax
  leaq    LJTI4_0(%rip), %rcx
  movslq  (%rcx,%rax,4), %rax
  addq    %rcx, %rax
  jmpq    *%rax
LBB4_2:
  callq   _recurse
  cmpl    $1, %eax
  ja      LBB4_9
  leaq    LJTI4_1(%rip), %rcx
  movslq  (%rcx,%rax,4), %rax
  addq    %rcx, %rax
  jmpq    *%rax
LBB4_5:
  movl    $5, %eax
  jmp     LBB4_7
LBB4_6:
  movl    $0xb8000000, %eax
LBB4_7:
  addl    $1, %eax
  retq
  nopl    (%rax)
LBB4_8:
  movl    $9, %eax
  retq
LBB4_9:
  xorl    %eax, %eax
  retq
  .p2align 2, 0x90
LJTI4_0:
  .long   LBB4_2-LJTI4_0
  .long   LBB4_5-LJTI4_0
LJTI4_1:
  .long   LBB4_8-LJTI4_1
  .long   LBB4_6-LJTI4_1
  .p2align 4, 0x0

  .p2align 4, 0x90
_recurse:
  pushq   %rbp
  movq    %rsp, %rbp
  movl    $1, %edi
  callq   _overlap
  popq    %rbp
  retq

## Calls _zero_pad as its tail on a condition, before it makes a frame of
## its own, as clang does on Darwin, which leaves no call frame information
## that tells how deep in its frame the jump runs.
  .p2align 4, 0x90
_cond_tail:
  cmpl    $0x58, %edi
  jne     _zero_pad
  pushq   %rbp
  movq    %rsp, %rbp
  movl    $1, %eax
  popq    %rbp
  retq

  .p2align 4, 0x90
_last:
  xorl    %eax, %eax
  retq

  .section __TEXT,__const
  .p2align 2
_jt3:
  .long   LBB3_0-_jt3
  .long   LBB3_2-_jt3
  .long   LBB3_1-_jt3
