; TaxiCall G3 SMS self-recovery patch v3 (PIC18F8722, MPLAB C18 firmware)
; Placed at program memory 0x6300 (after the v1 block 0x6000-0x6185 and
; the v2 block 0x6200-0x62E3). See v3-report.md for the full rationale.
;
; Problem (field report): calls work, but SMS commands sometimes get no
; response; a power cycle fixes it. In the "system B" SMS path the PIC is
; purely notification-driven: a received "+CMTI" line is classified in
; the low-ROM URC cluster (entry points around 0x051A-0x05B8), which
; increments RAM 0x2BA and arms the indication timer (0x2DD=1, 0x2DE=3,
; 0x2DF=30, 0x2D7/0x2D8=1055 ticks). The main state handler (0x287E) then
; calls function_055 (SMS read/process) once 0x2BA is pending, the
; indication timer has expired, 0x303==0 and 0x2E6==8. If the module
; drops the AT+CNMI setting, no +CMTI ever arrives, 0x2BA is never set
; and SMS stays dead until the next power cycle (boot re-applies CNMI).
; A full SIM SMS storage has the same symptom.
;
; Fix: raise exactly the same request a real +CMTI raises, periodically.
;   hook F (0x010E, Timer0 low-priority ISR): count ticks in RAM
;          0x2F8/0x2F9 (verified unreferenced in the original firmware).
;   hook G (0x1EF8, main cyclic preamble, next to the original periodic
;          CMGF/CNMI re-verification): when >= 7595 ticks (~3.0 min at
;          23.7 ms/tick) elapsed since the last check AND the firmware's
;          own idle gates pass (0x303==0 and 0x2E6==8, the same gates the
;          original CMGF/CNMI re-check uses), arm the SMS-check request:
;          0x2BA++ plus the same indication values the +CMTI action sets.
;          Everything downstream (25 s indication delay, idle-gated
;          function_055 call with WDT off/on, CMGL read -> parse ->
;          process -> reply, whose send path ends with CMGD delete-all)
;          is original, untouched code.
; If a real +CMTI request is already pending with its indication alive,
; the poll just re-arms the 3-minute timer (that run IS the check). If a
; pending request lost its indication state (0x2DE==0, a combination the
; original consumer at 0x287E can never fire on), only the indication
; registers are re-armed, un-stranding the request.
; No EEPROM is used: losing the counter/snapshot on RESET is harmless.

        list    p=18f8722

STATUS  equ     0xFD8

; bank-2 RAM (access with movlb 0x02, banked bit = 1)
T16L    equ     0xD7            ; 0x2D7 16-bit tick counter, low
T16H    equ     0xD8            ; 0x2D8 16-bit tick counter, high
REQ     equ     0xBA            ; 0x2BA SMS-check request (set on +CMTI)
IND1    equ     0xDD            ; 0x2DD Timer2 indication state
IND2    equ     0xDE            ; 0x2DE Timer2 indication phase
IND3    equ     0xDF            ; 0x2DF Timer2 indication timer
DEB     equ     0xE6            ; 0x2E6 RF5/RB4 debounce (8 = stable idle)
CNTH    equ     0xB9            ; 0x2B9 housekeeping counter, high
CNTL    equ     0xB8            ; 0x2B8 housekeeping counter, low

; v3 private RAM 0x2F8-0x2FF (no references anywhere in the original code)
PCNT_L  equ     0xF8            ; 0x2F8 poll tick counter, low
PCNT_H  equ     0xF9            ; 0x2F9 poll tick counter, high
PSNP_L  equ     0xFA            ; 0x2FA last-check snapshot, low
PSNP_H  equ     0xFB            ; 0x2FB last-check snapshot, high
PMAGIC  equ     0xFC            ; 0x2FC 0xA5 = snapshot valid
PTMP_H  equ     0xFD            ; 0x2FD scratch: counter/elapsed high
PTMP_L  equ     0xFE            ; 0x2FE scratch: counter/elapsed low

POLL_L  equ     0xAB            ; 7595 ticks = 0x1DAB (~180 s at 23.7 ms)
POLL_H  equ     0x1D
MAGIC_V equ     0xA5

        org     0x6300

; ---------------------------------------------------------------------------
; patch_v3_tick: hook F at 0x010E in the Timer0 low-priority ISR.
; Replaces "movf 0x2D7,W,B" + "iorwf 0x2D8,W,B" (the zero test of the
; 16-bit tick counter that the ISR is about to decrement). Counts one
; tick in 0x2F8/0x2F9, then executes the two replaced instructions as a
; shoulder so W and the Z/N flags are exactly as in the original code
; (incf does not touch C/DC; the shoulder's iorwf sets Z/N last).
; ---------------------------------------------------------------------------
patch_v3_tick:
        movlb   0x02
        incf    PCNT_L, 1, 1
        btfsc   STATUS, 2, 0            ; wrapped to 0 (Z=1) -> count high
        incf    PCNT_H, 1, 1
        movf    T16L, 0, 1              ; shoulder
        iorwf   T16H, 0, 1              ; shoulder (sets Z/N)
        return

; ---------------------------------------------------------------------------
; patch_v3_poll: hook G at 0x1EF8 in main's cyclic preamble.
; Replaces "movf 0x2B8,W,B" + "iorwf 0x2B9,W,B" (zero test of the original
; 2880-iteration CMGF/CNMI re-verification counter). Runs on every main
; loop pass; the replaced instructions are executed as a shoulder at the
; end, so the following bnz behaves exactly as in the original code.
; Entry: BSR=2 (set at 0x1EF6), FSR2 = main frame (never touched here),
; W free. No function calls are made; only the request/indication RAM
; and the v3 private RAM are written.
; ---------------------------------------------------------------------------
patch_v3_poll:
        movlb   0x02
        ; --- read the tick counter consistently (high, low, high) ---
        movf    PCNT_H, 0, 1
        movwf   PTMP_H, 1
        movf    PCNT_L, 0, 1
        movwf   PTMP_L, 1
        movf    PCNT_H, 0, 1
        subwf   PTMP_H, 0, 1            ; 0 iff high unchanged
        bz      pv3_cnt_ok
        movf    PCNT_H, 0, 1            ; high changed mid-read: redo low
        movwf   PTMP_H, 1
        movf    PCNT_L, 0, 1
        movwf   PTMP_L, 1
pv3_cnt_ok:
        ; --- first pass after boot: initialise the snapshot, no poll ---
        movlw   MAGIC_V
        cpfseq  PMAGIC, 1
        bra     pv3_init
        bra     pv3_check
pv3_init:
        movf    PTMP_L, 0, 1
        movwf   PSNP_L, 1
        movf    PTMP_H, 0, 1
        movwf   PSNP_H, 1
        movlw   MAGIC_V
        movwf   PMAGIC, 1
        bra     pv3_shoulder
pv3_check:
        ; --- elapsed = counter - snapshot (16-bit) ---
        movf    PSNP_L, 0, 1
        subwf   PTMP_L, 0, 1
        movwf   PTMP_L, 1               ; PTMP_L = elapsed low
        movf    PSNP_H, 0, 1
        subwfb  PTMP_H, 0, 1
        movwf   PTMP_H, 1               ; PTMP_H = elapsed high
        ; --- elapsed >= 7595 ticks (~3.0 min)? ---
        movlw   POLL_H
        subwf   PTMP_H, 0, 1
        bnc     pv3_shoulder            ; elapsed high < 0x1D: not due
        bnz     pv3_due                 ; elapsed high > 0x1D: due
        movlw   POLL_L                  ; equal: compare low byte
        subwf   PTMP_L, 0, 1
        bnc     pv3_shoulder            ; elapsed low < 0xAB: not due
pv3_due:
        ; --- idle gates, identical to the original re-verification ---
        movlb   0x03
        movf    0x03, 0, 1              ; 0x303
        bnz     pv3_shoulder            ; not idle: defer (snapshot kept)
        movlb   0x02
        movlw   0x08
        subwf   DEB, 0, 1               ; 0x2E6 == 8?
        bnz     pv3_shoulder            ; handset not stable-idle: defer
        ; --- is a check already pending? ---
        movf    REQ, 0, 1               ; 0x2BA
        bz      pv3_arm_new
        movf    IND2, 0, 1              ; 0x2DE: indication still armed?
        bnz     pv3_snap                ; yes: that run is the check
        bra     pv3_arm_regs            ; stranded request: re-arm only
pv3_arm_new:
        incf    REQ, 1, 1               ; 0x2BA++ (same as +CMTI action)
pv3_arm_regs:
        movlw   0x01
        movwf   IND1, 1                 ; 0x2DD = 1
        movlw   0x03
        movwf   IND2, 1                 ; 0x2DE = 3
        movlw   0x1E
        movwf   IND3, 1                 ; 0x2DF = 30
        movlw   0x1F
        movwf   T16L, 1                 ; 0x2D7 = 0x1F
        movlw   0x04
        movwf   T16H, 1                 ; 0x2D8 = 0x04 (1055 ticks ~ 25 s)
pv3_snap:
        ; snapshot := current counter (a torn read here only shifts the
        ; next interval by a few seconds in the worst case)
        movf    PCNT_L, 0, 1
        movwf   PSNP_L, 1
        movf    PCNT_H, 0, 1
        movwf   PSNP_H, 1
pv3_shoulder:
        movlb   0x02
        movf    CNTL, 0, 1              ; shoulder: original movf 0x2B8,W,B
        iorwf   CNTH, 0, 1              ; shoulder: original iorwf 0x2B9,W,B
        return

        end
