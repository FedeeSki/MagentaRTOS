.syntax unified
.cpu cortex-m33
.thumb

/* Shared ABI constants — verified against C structs via _Static_assert in os_kernel.c */
.equ TCB_OFF_STACK_PTR,   0
.equ TCB_OFF_STACK_BASE,  4
.equ TCB_OFF_STACK_SIZE,  8
.equ TCB_OFF_FLAGS,       12

.equ OS_BASEPRI_KERNEL,   0xA0
.equ OS_CTX_SW_FRAME_MAX, 104
.equ OS_SW_FRAME_BASIC,   40
.equ OS_HW_FRAME_BASIC,   32
.equ OS_HW_FRAME_FPU,     104
.equ OS_FAULT_STACK_CORR, 5

.equ EXC_RETURN_THREAD_PSP_BASIC, 0xFFFFFFFD
.equ EXC_RETURN_THREAD_PSP_FPU,   0xFFFFFFED

.global isr_pendsv
.type isr_pendsv, %function
.extern currentTCB
.extern OS_Scheduler
.extern OS_MPU_Switch

.global isr_svcall
.type isr_svcall, %function
.extern OS_Syscall_Handler

.extern OS_Fault_Handler

/* Dedicated 512-byte emergency fault stack (8-byte aligned).
 * Preserves live MSP frames on Handler-Mode faults while guaranteeing a clean stack
 * even if the kernel MSP hit MSPLIM. */
.section .bss.os_fault_stack, "aw", %nobits
.balign 8
os_fault_stack:
    .space 512
os_fault_stack_top:

.section .text

/* -------------------------------------------------------------------------
 * Fault Trampolines: capture original MSP/PSP first, then pivot to dedicated
 * emergency fault stack with MSPLIM cleared so OS_Fault_Handler never faults
 * ------------------------------------------------------------------------- */
.macro FAULT_TRAMPOLINE name, fault_id
.global \name
.type \name, %function
\name:
    TST     LR, #4
    ITE     EQ
    MRSEQ   R1, MSP
    MRSNE   R1, PSP
    MOV     R0, #\fault_id
    MOV     R2, LR
    B       fault_pivot_to_emergency_stack
.endm

FAULT_TRAMPOLINE isr_hardfault,  1
FAULT_TRAMPOLINE isr_memmanage,  2
FAULT_TRAMPOLINE isr_busfault,   3
FAULT_TRAMPOLINE isr_usagefault, 4

fault_pivot_to_emergency_stack:
    MOVS    R3, #0
    MSR     MSPLIM, R3
    LDR     R3, =os_fault_stack_top
    MSR     MSP, R3
    ISB
    B       OS_Fault_Handler

/* -------------------------------------------------------------------------
 * isr_svcall: System Call Gatekeeper (AAPCS 8-byte aligned + bilateral PSP guard)
 * Passes R0 = SVC ID, R1 = frame_ptr, R2 = EXC_RETURN to OS_Syscall_Handler
 * ------------------------------------------------------------------------- */
isr_svcall:
    TST     LR, #4
    BEQ     svcall_from_msp

    /* Called from PSP (Thread Mode): verify bilateral stack bounds before dereferencing */
    MRS     R0, PSP
    LDR     R1, =currentTCB
    LDR     R1, [R1]
    CMP     R1, #0
    BEQ     svcall_stack_corrupt

    /* Frame must be 4-byte aligned */
    TST     R0, #3
    BNE     svcall_stack_corrupt

    LDR     R2, [R1, #TCB_OFF_STACK_BASE]   /* R2 = stack_base */
    LDR     R3, [R1, #TCB_OFF_STACK_SIZE]   /* R3 = stack_size_bytes */
    ADD     R3, R2, R3                      /* R3 = stack_top */

    /* Lower bound: R0 >= stack_base */
    CMP     R0, R2
    BLO     svcall_stack_corrupt

    /* Upper bound: R0 <= stack_top && (stack_top - R0) >= hw_frame_size */
    CMP     R0, R3
    BHI     svcall_stack_corrupt
    SUB     R3, R3, R0
    TST     LR, #0x10
    ITE     NE
    MOVNE   R12, #OS_HW_FRAME_BASIC
    MOVEQ   R12, #OS_HW_FRAME_FPU
    CMP     R3, R12
    BLO     svcall_stack_corrupt
    B       svcall_dispatch

svcall_from_msp:
    MRS     R0, MSP

svcall_dispatch:
    /* Extract SVC immediate from [Stacked_PC - 2] */
    LDR     R1, [R0, #24]
    LDRB    R1, [R1, #-2]

    /* R0 = SVC ID, R1 = frame_ptr, R2 = EXC_RETURN */
    MOV     R3, R0
    MOV     R0, R1
    MOV     R1, R3
    MOV     R2, LR

    /* Maintain 8-byte AAPCS alignment on MSP before C call */
    PUSH    {R4, LR}
    BL      OS_Syscall_Handler
    POP     {R4, LR}
    BX      LR

svcall_stack_corrupt:
    MOV     R1, R0
    MOV     R0, #OS_FAULT_STACK_CORR
    MOV     R2, LR
    B       fault_pivot_to_emergency_stack

/* -------------------------------------------------------------------------
 * isr_pendsv: Context Switch with BASEPRI, bilateral PSP guard, PSPLIM+104
 * and EXC_RETURN validation before BX LR
 * ------------------------------------------------------------------------- */
isr_pendsv:
    /* Save BASEPRI in R3 and mask kernel exceptions (>= 0xA0) */
    MRS     R3, BASEPRI
    MOV     R1, #OS_BASEPRI_KERNEL
    MSR     BASEPRI_MAX, R1
    DSB
    ISB

    /* 1. Save outgoing context if PSP != 0 */
    MRS     R0, PSP
    CMP     R0, #0
    BEQ     pendsv_skip_save

    LDR     R1, =currentTCB
    LDR     R1, [R1]
    CMP     R1, #0
    BEQ     pendsv_stack_corrupt

    /* Bilateral guard before writing software frame via R0 */
    TST     R0, #3
    BNE     pendsv_stack_corrupt

    LDR     R2, [R1, #TCB_OFF_STACK_BASE]   /* R2 = stack_base */
    LDR     R12, [R1, #TCB_OFF_STACK_SIZE]  /* R12 = stack_size_bytes */
    ADD     R12, R2, R12                    /* R12 = stack_top */

    /* Upper bound: R0 <= stack_top && (stack_top - R0) >= hw_frame_size */
    CMP     R0, R12
    BHI     pendsv_stack_corrupt
    SUB     R12, R12, R0
    TST     LR, #0x10
    ITE     NE
    MOVNE   R1, #OS_HW_FRAME_BASIC
    MOVEQ   R1, #OS_HW_FRAME_FPU
    CMP     R12, R1
    BLO     pendsv_stack_corrupt

    /* Lower bound: R0 >= stack_base && (R0 - stack_base) >= sw_frame_size */
    CMP     R0, R2
    BLO     pendsv_stack_corrupt
    SUB     R12, R0, R2
    TST     LR, #0x10
    ITE     NE
    MOVNE   R1, #OS_SW_FRAME_BASIC
    MOVEQ   R1, #OS_CTX_SW_FRAME_MAX
    CMP     R12, R1
    BLO     pendsv_stack_corrupt

    /* Bounds verified: save Lazy FPU (if active) + core callee-saved frame */
    TST     LR, #0x10
    IT      EQ
    VSTMDBEQ R0!, {S16-S31}

    STMDB   R0!, {R4-R11, R12, LR}

    LDR     R1, =currentTCB
    LDR     R1, [R1]
    STR     R0, [R1, #TCB_OFF_STACK_PTR]

pendsv_skip_save:
    /* 2. Run O(1) Scheduler (keep R3=prev_basepri and LR on 8-byte aligned MSP) */
    PUSH    {R3, LR}
    BL      OS_Scheduler

    /* 3. Reconfigure dynamic MPU stack region for incoming task */
    LDR     R1, =currentTCB
    LDR     R1, [R1]
    LDR     R0, [R1, #TCB_OFF_STACK_BASE]
    LDR     R1, [R1, #TCB_OFF_STACK_SIZE]
    BL      OS_MPU_Switch

    POP     {R3, LR}

    /* 4. Restore incoming task context */
    LDR     R1, =currentTCB
    LDR     R1, [R1]
    LDR     R0, [R1, #TCB_OFF_STACK_PTR]

    LDMIA   R0!, {R4-R11, R12, LR}

    /* Defense-in-depth: verify restored LR is strictly an allowed Thread/PSP EXC_RETURN */
    LDR     R2, =EXC_RETURN_THREAD_PSP_BASIC
    CMP     LR, R2
    BEQ     pendsv_lr_valid
    LDR     R2, =EXC_RETURN_THREAD_PSP_FPU
    CMP     LR, R2
    BNE     pendsv_stack_corrupt

pendsv_lr_valid:
    TST     LR, #0x10
    IT      EQ
    VLDMIAEQ R0!, {S16-S31}

    /* Update PSP first, then enforce PSPLIM = stack_base + OS_CTX_SW_FRAME_MAX (104) */
    MSR     PSP, R0
    LDR     R2, [R1, #TCB_OFF_STACK_BASE]
    ADD     R2, R2, #OS_CTX_SW_FRAME_MAX
    MSR     PSPLIM, R2

    /* 5. Set Thread Mode privilege according to TCB->flags BIT0 */
    LDRB    R2, [R1, #TCB_OFF_FLAGS]
    TST     R2, #1
    BNE     pendsv_priv

    MOV     R1, #3                  /* Unprivileged Thread Mode + PSP */
    MSR     CONTROL, R1
    ISB
    B       pendsv_done

pendsv_priv:
    MOV     R1, #2                  /* Privileged Thread Mode + PSP */
    MSR     CONTROL, R1
    ISB

pendsv_done:
    MSR     BASEPRI, R3
    ISB
    BX      LR

pendsv_stack_corrupt:
    MOV     R1, R0
    MOV     R0, #OS_FAULT_STACK_CORR
    MOV     R2, LR
    B       fault_pivot_to_emergency_stack
