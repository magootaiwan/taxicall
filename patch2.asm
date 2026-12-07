; TaxiCall G3 auto-recovery patch v2 (PIC18F8722, MPLAB C18 firmware)
; Placed at program memory 0x6200 (after the v1 SMS-reboot block).
; See autorecovery-report.md for the design rationale.
;
; Shared abnormal-stop counter: data EEPROM 0xE1 (unused area 0xD4-0xEF;
; does not collide with v1 flag 0xD4 / saved number 0xD5-0xE0).
;   bump:  old = EEPROM[0xE1] (0xFF treated as 0); new = old + 1; store new.
;   new <= 9  -> show the abnormal indication for ~59 s, then RESET.
;   new >= 10 -> fall back to the original permanent stop / display.
; The counter is cleared by ee_counter_clear, called from the v1 hook C
; routine (patch_boot_completed) whenever boot completes successfully.
;
; Waits use the firmware's own 16-bit tick counter RAM 0x2D7/0x2D8, which
; the Timer0 low-priority ISR decrements once per tick. Tick period:
; T0CON=0x57 (8-bit, Fosc/4, prescaler 1:256, no TMR0L reload) at
; 11.0592 MHz -> 1 tick = 256*256/(11.0592e6/4) = 23.7 ms.
; Budget 2500 ticks = approx. 59 s.
;
; Calling conventions (same as v1 patch, verified against existing sites):
;   function_006 (0x0698): push data, addr, 0x00; pop with 3x POSTDEC1.
;   function_007 (0x06C6): push addr, 0x00; pop with 2x POSTDEC1; W = value.
;   Both are leaf routines that touch neither PROD nor FSR0 (verified in
;   disassembly for v1), and preserve FSR2 via the C18 frame convention.
;   function_010 (0x0894): no args, no frame; pulses the LED selected by
;   RAM 0x2E5 (1=LATG3 red, 2=LATG4 green): on 7 ticks, off 7 ticks.
;   Leaves BSR=2. Touches W, 0x2DB, LATG3/4 only.
;   function_030 (0x14A8): no args; module reset (turns WDT off at entry).

        list    p=18f8722

F006    equ     0x0698
F007    equ     0x06C6
F010    equ     0x0894
F030    equ     0x14A8
F011BODY equ    0x08C0          ; function_011 body after its first movff

POSTDEC1 equ    0xFE5
POSTINC1 equ    0xFE6
PLUSW1  equ     0xFE3
FSR2L   equ     0xFD9
PRODL   equ     0xFF3
PRODH   equ     0xFF4
LATG    equ     0xF8F

; bank-2 RAM (access with movlb 0x02, banked bit = 1)
T16L    equ     0xD7            ; 0x2D7 16-bit tick counter, low
T16H    equ     0xD8            ; 0x2D8 16-bit tick counter, high
TICK    equ     0xDB            ; 0x2DB 8-bit tick counter
ENGEN   equ     0xE2            ; 0x2E2 LED blink engine enable
ENGSEL  equ     0xE5            ; 0x2E5 LED selector (1=red, 2=green)

EE_CNT  equ     0xE1            ; abnormal-stop counter in data EEPROM
CNT_LIM equ     0x0A            ; permanent stop when counter reaches 10

BUDGET_L equ    0xC4            ; 2500 = 0x09C4 ticks (~59 s)
BUDGET_H equ    0x09

        org     0x6200

; ---------------------------------------------------------------------------
; ee_counter_clear: if EEPROM[0xE1] != 0, write 0.
; Called from patch_boot_completed (v1 hook C) on successful boot.
; Clobbers W, PRODL. FSR1 pushes/pops are balanced; FSR2 preserved by
; function_006/007 frame convention.
; ---------------------------------------------------------------------------
ee_counter_clear:
        movlw   EE_CNT
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        call    F007, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        iorlw   0x00
        bz      ecc_done
        clrf    POSTINC1, 0             ; push data = 0x00
        movlw   EE_CNT
        movwf   POSTINC1, 0             ; push addr
        clrf    POSTINC1, 0             ; push 0x00
        call    F006, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
ecc_done:
        return

; ---------------------------------------------------------------------------
; ee_bump: counter = (old == 0xFF ? 0 : old) + 1; store it; return W = new.
; Clobbers W, PRODL.
; ---------------------------------------------------------------------------
ee_bump:
        movlw   EE_CNT
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        call    F007, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movwf   PRODL, 0                ; PRODL = old
        movlw   0xFF
        cpfseq  PRODL, 0
        bra     eb_inc
        clrf    PRODL, 0                ; uninitialised (0xFF) counts as 0
eb_inc:
        incf    PRODL, 1, 0             ; PRODL = new
        movf    PRODL, 0, 0
        movwf   POSTINC1, 0             ; push data = new
        movlw   EE_CNT
        movwf   POSTINC1, 0             ; push addr
        clrf    POSTINC1, 0             ; push 0x00
        call    F006, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    PRODL, 0, 0             ; W = new counter
        return

; ---------------------------------------------------------------------------
; patch_halt1: hook at 0x149A in function_029 (module status timeout).
; Replaces "bsf LATG,LATG3" (0x149A) + "bra $" (0x149C). Never returns.
; At entry the blink engine is already disabled (0x2E2 cleared at 0x1498)
; and the WDT is off in this boot phase, exactly as in the original halt.
; ---------------------------------------------------------------------------
patch_halt1:
        bsf     LATG, 3, 0              ; shoulder: red LED on (solid)
        call    ee_bump                 ; W = new counter
        sublw   CNT_LIM-1               ; C=1 iff counter <= 9
        bnc     ph1_halt                ; counter >= 10: original stop
        ; wait ~59 s with the red LED on (2500 ticks on 0x2D7/0x2D8)
        movlb   0x02
        movlw   BUDGET_L
        movwf   T16L, 1
        movlw   BUDGET_H
        movwf   T16H, 1
ph1_wait:
        movf    T16L, 0, 1
        iorwf   T16H, 0, 1
        bnz     ph1_wait
        reset                           ; reboot and try again
ph1_halt:
        bra     $                       ; permanent stop (as original)

; ---------------------------------------------------------------------------
; patch_recovery2: hook at 0x08BC, function_011 entry.
; Replaces the first prologue instruction "movff FSR2L, POSTINC1".
; function_011 is the permanent error display (error code 1..4 in a
; 1-byte argument pushed by the caller; at entry it sits at [FSR1-1]).
;   counter >= 10: restore the stack, execute the replaced movff and
;                  jump into the original body at 0x08C0 (untouched
;                  permanent display).
;   counter <  10: call function_030 (module reset, as the original
;                  does first), then reproduce the original display
;                  loop (pulse train on alternating red/green, 42-tick
;                  pause) until the 2500-tick budget runs out, then
;                  RESET. Never returns, like the original.
; The error code is kept as a copy on the software stack ([FSR1-1])
; for the whole routine; every call made from here is stack-balanced.
; ---------------------------------------------------------------------------
patch_recovery2:
        movlw   0xFF
        movf    PLUSW1, 0, 0            ; W = error code at [FSR1-1]
        movwf   POSTINC1, 0             ; push a copy (now at [FSR1-1])
        call    ee_bump                 ; W = new counter
        sublw   CNT_LIM-1               ; C=1 iff counter <= 9
        bc      pr2_recover
        ; --- permanent: rejoin the original function_011 ---
        movf    POSTDEC1, 1, 0          ; pop the saved copy (FSR1 restored)
        movff   FSR2L, POSTINC1         ; shoulder: replaced instruction
        goto    F011BODY
pr2_recover:
        call    F030, 0                 ; module reset (original does this first)
        ; display state, identical to original after function_030:
        bcf     LATG, 3, 0              ; red off
        movlb   0x02
        clrf    ENGEN, 1                ; blink engine off
        movlw   0x01
        movwf   ENGSEL, 1               ; selector = 1 (red)
        ; tick budget 2500 (~59 s)
        movlw   BUDGET_L
        movwf   T16L, 1
        movlw   BUDGET_H
        movwf   T16H, 1
pr2_loop:
        movlb   0x02
        movf    T16L, 0, 1
        iorwf   T16H, 0, 1
        bz      pr2_reset               ; budget exhausted -> reboot
        ; pulse count = error code if 1..4, else 0 (as original decode)
        movlw   0xFF
        movf    PLUSW1, 0, 0            ; W = saved error code
        movwf   PRODL, 0                ; tentative count = code
        bz      pr2_tog                 ; code 0 -> 0 pulses
        sublw   0x04                    ; C=1 iff code <= 4
        bc      pr2_pulse
        clrf    PRODL, 0                ; code > 4 -> 0 pulses
        bra     pr2_tog
pr2_pulse:
        movf    PRODL, 0, 0
        bz      pr2_tog
        call    F010, 0                 ; one pulse on the selected LED
        decf    PRODL, 1, 0
        bra     pr2_pulse
pr2_tog:
        ; toggle selector 1 <-> 2 (same logic as original 0x0904..0x0912)
        movlb   0x02
        decf    ENGSEL, 0, 1            ; W = selector - 1
        bnz     pr2_sel1
        movlw   0x02
        movwf   ENGSEL, 1
        bra     pr2_wait
pr2_sel1:
        movlw   0x01
        movwf   ENGSEL, 1
pr2_wait:
        movlw   0x2A                    ; 42 ticks (~1.0 s)
        movwf   TICK, 1
pr2_wait2:
        movf    TICK, 0, 1
        bnz     pr2_wait2
        bra     pr2_loop
pr2_reset:
        reset

        end
