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
.extern g_fpu_last_owner
.extern g_fpu_scrub_count
.extern g_fpu_zeros
.extern g_fpu_scrub_enabled

.global isr_svcall
.type isr_svcall, %function
.extern OS_Syscall_Handler

.extern OS_Fault_Handler
.extern OS_Fault_TryContainUserFault
.extern g_pendsv_skip_save
.extern g_fault_dummy_frame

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
 * Fault Trampolines:
 *   - isr_hardfault: ALWAYS non-containable -> pivots straight to emergency stack
 *   - isr_memmanage/busfault/usagefault/debugmonitor/securefault: try User Fault
 *     Containment first; if contained (R0 != 0), clear PSP and tail-chain to PendSV;
 *     otherwise restore exact R0/R1/R2 and pivot to emergency watchdog reboot!
 * ------------------------------------------------------------------------- */
.global isr_hardfault
.type isr_hardfault, %function
isr_hardfault:
    TST     LR, #4
    ITE     EQ
    MRSEQ   R1, MSP
    MRSNE   R1, PSP
    MOV     R0, #1
    MOV     R2, LR
    B       fault_pivot_to_emergency_stack

.macro CONTAINABLE_FAULT_TRAMPOLINE name, fault_id
.global \name
.type \name, %function
\name:
    TST     LR, #4
    ITE     EQ
    MRSEQ   R1, MSP
    MRSNE   R1, PSP
    MOV     R0, #\fault_id
    MOV     R2, LR
    PUSH    {R0, R1, R2, LR}        /* 16 bytes: preserves 8-byte AAPCS alignment & exact args */
    BL      OS_Fault_TryContainUserFault
    CMP     R0, #0
    BNE     fault_contained_exit
    POP     {R0, R1, R2, LR}
    B       fault_pivot_to_emergency_stack
.endm

CONTAINABLE_FAULT_TRAMPOLINE isr_memmanage,    2
CONTAINABLE_FAULT_TRAMPOLINE isr_busfault,     3
CONTAINABLE_FAULT_TRAMPOLINE isr_usagefault,   4
CONTAINABLE_FAULT_TRAMPOLINE isr_debugmonitor, 6
CONTAINABLE_FAULT_TRAMPOLINE isr_securefault,  7

fault_contained_exit:
    POP     {R0, R1, R2, LR}        /* Rebalance MSP */
    MOVS    R0, #0
    MSR     PSPLIM, R0
    MOVS    R0, #2                  /* Privileged Thread + PSP so unstacking uses PRIVDEFENA (never User MPU) */
    MSR     CONTROL, R0
    LDR     R0, =g_fault_dummy_frame
    ADDS    R0, R0, #32             /* Point PSP to valid 8-word basic frame at &g_fault_dummy_frame[8] */
    MSR     PSP, R0
    LDR     LR, =EXC_RETURN_THREAD_PSP_BASIC /* Force basic 32-byte non-FP return */
    ISB
    BX      LR                      /* Enters pending PendSV immediately; PendSV restores next task's CONTROL */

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
    PUSH    {R0, R1, R2, LR}
    BL      OS_Fault_TryContainUserFault
    CMP     R0, #0
    BNE     fault_contained_exit
    POP     {R0, R1, R2, LR}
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

    /* 1. Save outgoing context unless initial boot (PSP == 0) or fault-contained exit */
    LDR     R1, =g_pendsv_skip_save
    LDR     R2, [R1]
    CMP     R2, #0
    BEQ     pendsv_check_psp
    MOVS    R2, #0
    STR     R2, [R1]
    B       pendsv_skip_save

pendsv_check_psp:
    MRS     R0, PSP
    CMP     R0, #0
    BEQ     pendsv_skip_save

    LDR     R1, =currentTCB
    LDR     R1, [R1]
    CMP     R1, #0
    BEQ     pendsv_save_stack_corrupt

    /* Bilateral guard before writing software frame via R0 */
    TST     R0, #3
    BNE     pendsv_save_stack_corrupt

    LDR     R2, [R1, #TCB_OFF_STACK_BASE]   /* R2 = stack_base */
    LDR     R12, [R1, #TCB_OFF_STACK_SIZE]  /* R12 = stack_size_bytes */
    ADD     R12, R2, R12                    /* R12 = stack_top */

    /* Upper bound: R0 <= stack_top && (stack_top - R0) >= hw_frame_size */
    CMP     R0, R12
    BHI     pendsv_save_stack_corrupt
    SUB     R12, R12, R0
    TST     LR, #0x10
    ITE     NE
    MOVNE   R1, #OS_HW_FRAME_BASIC
    MOVEQ   R1, #OS_HW_FRAME_FPU
    CMP     R12, R1
    BLO     pendsv_save_stack_corrupt

    /* Lower bound: R0 >= stack_base && (R0 - stack_base) >= sw_frame_size */
    CMP     R0, R2
    BLO     pendsv_save_stack_corrupt
    SUB     R12, R0, R2
    TST     LR, #0x10
    ITE     NE
    MOVNE   R1, #OS_SW_FRAME_BASIC
    MOVEQ   R1, #OS_CTX_SW_FRAME_MAX
    CMP     R12, R1
    BLO     pendsv_save_stack_corrupt

    /* Bounds verified: reload outgoing currentTCB, save Lazy FPU (if active) + core frame */
    LDR     R1, =currentTCB
    LDR     R1, [R1]

    TST     LR, #0x10
    BNE     pendsv_save_core
    VSTMDB  R0!, {S16-S31}
    LDR     R2, =g_fpu_last_owner
    STR     R1, [R2]
    LDRB    R2, [R1, #TCB_OFF_FLAGS]
    ORR     R2, R2, #2              /* OS_TASK_FLAG_FPU_ACTIVE */
    STRB    R2, [R1, #TCB_OFF_FLAGS]

pendsv_save_core:
    STMDB   R0!, {R4-R11, R12, LR}
    STR     R0, [R1, #TCB_OFF_STACK_PTR]

pendsv_skip_save:
    /* 2. Run O(1) Scheduler (keep R3=prev_basepri and LR on 8-byte aligned MSP) */
    PUSH    {R3, LR}
    BL      OS_Scheduler

    /* 3. Reconfigure dynamic MPU (REG 1 stack + REG 2..5 per-task domains) */
    LDR     R0, =currentTCB
    LDR     R0, [R0]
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
    BNE     pendsv_restore_corrupt

pendsv_lr_valid:
    TST     LR, #0x10
    BNE     pendsv_check_fpu_scrub

    /* Incoming task uses FPU: restore S16-S31 and update ownership */
    VLDMIA  R0!, {S16-S31}
    LDR     R2, =g_fpu_last_owner
    STR     R1, [R2]
    B       pendsv_set_psp

pendsv_check_fpu_scrub:
    /* Selective FPU register scrubbing: zero S0-S31 + FPSCR when switching from a
     * different FPU owner (or dirty fault state) to an Unprivileged non-FPU task.
     * Zero cost between non-FPU tasks (g_fpu_last_owner == NULL). */
    LDRB    R2, [R1, #TCB_OFF_FLAGS]
    TST     R2, #1                  /* Skip for Privileged non-FPU tasks (e.g. Idle) */
    BNE     pendsv_set_psp

    LDR     R12, =g_fpu_last_owner
    LDR     R2, [R12]
    CMP     R2, #0
    BEQ     pendsv_set_psp
    CMP     R2, R1
    BEQ     pendsv_set_psp

    LDR     R2, =g_fpu_scrub_enabled
    LDR     R2, [R2]
    CMP     R2, #0
    BEQ     pendsv_set_psp

    LDR     R2, =g_fpu_zeros
    VLDMIA  R2, {S0-S15}
    VLDMIA  R2, {S16-S31}
    MOVS    R2, #0
    VMSR    FPSCR, R2
    STR     R2, [R12]               /* g_fpu_last_owner = NULL */

    LDR     R12, =g_fpu_scrub_count
    LDR     R2, [R12]
    ADDS    R2, R2, #1
    STR     R2, [R12]

pendsv_set_psp:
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

pendsv_save_stack_corrupt:
    /* Outgoing task corrupted its own PSP: try User Fault Containment while preserving R3=prev_basepri */
    MOV     R1, R0
    MOV     R0, #OS_FAULT_STACK_CORR
    MOV     R2, LR
    PUSH    {R0, R1, R2, R3, R4, LR} /* 24 bytes (8-byte aligned), preserves R3 & exact fault args */
    BL      OS_Fault_TryContainUserFault
    CMP     R0, #0
    BEQ     pendsv_save_corrupt_reboot
    POP     {R0, R1, R2, R3, R4, LR}
    MOVS    R0, #0
    MSR     PSPLIM, R0
    MSR     PSP, R0
    ISB
    B       pendsv_skip_save

pendsv_save_corrupt_reboot:
    POP     {R0, R1, R2, R3, R4, LR}
    B       fault_pivot_to_emergency_stack

pendsv_restore_corrupt:
    /* Incoming task's kernel-saved context is corrupt -> ALWAYS fatal kernel reboot */
    MOV     R1, R0
    MOV     R0, #OS_FAULT_STACK_CORR
    MOV     R2, LR
    B       fault_pivot_to_emergency_stack
