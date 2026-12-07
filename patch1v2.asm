; TaxiCall G3 SMS reboot patch (PIC18F8722, MPLAB C18 firmware)
; Placed at program memory 0x6000. See patch-design.md section 8.
; v2 variant (this file): patch_boot_completed additionally calls
; ee_counter_clear (0x6200, patch2.asm) to reset the auto-recovery
; abnormal-stop counter on successful boot. Everything else is v1.
; Calling conventions copied from existing call sites in TaxiCallG3.dis:
;   function_073 (0x55EA): push n(L,H), RAM(L,H), ROM(L,H,U via Common_RAM 0..2)
;                          = 7 bytes; after call: save W to Common_RAM+3,
;                          movlw 7 / subwf FSR1L,F to discard, reload W.
;   function_076 (0x56A8): push ROM(L,H,U via Common_RAM 0..2), RAM(L,H)
;                          = 5 bytes; after call: movlw 5 / subwf FSR1L,F.
;   function_006 (0x0698): push data, addr, 0x00 = 3 bytes;
;                          after call: 3x movf POSTDEC1,F.
;   function_007 (0x06C6): push addr, 0x00 = 2 bytes;
;                          after call: 2x movf POSTDEC1,F (W = result, preserved).
;   function_056 (0x4E40): no args. Dest number = RAM 0x02AA, body = RAM 0x0200.
;   function_003 (0x0262): no args.
; Loop state uses PRODL (counter) and FSR0 (pointer): function_006/007 are
; leaf routines that touch neither (verified in disassembly).

        list    p=18f8722

F003    equ     0x0262
FCLEAR  equ     0x6200          ; v2: ee_counter_clear in patch2 block
F006    equ     0x0698
F007    equ     0x06C6
F056    equ     0x4E40
F073    equ     0x55EA
F076    equ     0x56A8

POSTDEC1 equ    0xFE5
POSTINC1 equ    0xFE6
FSR1L   equ     0xFE1
FSR0L   equ     0xFE9
FSR0H   equ     0xFEA
INDF0   equ     0xFEF
PRODL   equ     0xFF3
CRAM0   equ     0x000
CRAM1   equ     0x001
CRAM2   equ     0x002
CRAM3   equ     0x003

EE_FLAG equ     0xD4            ; reboot flag in data EEPROM
EE_NUM  equ     0xD5            ; saved sender number in data EEPROM
MAGIC   equ     0xA5

        org     0x6000

; ---------------------------------------------------------------------------
; patch_check_reboot: hooks A (0x04366) and B (0x048C2) in function_054/055.
; Shoulder: movlb 0x03 / clrf 0x30B,B (the replaced instructions).
; If body at RAM 0x0200 starts with "reboot" followed by 0x00/0x0D/0x0A:
; send "start reboot", save sender number (0x02AA) to EEPROM, set flag, RESET.
; Otherwise return with no side effects beyond the shoulder instructions.
; ---------------------------------------------------------------------------
patch_check_reboot:
        movlb   0x03
        clrf    0x0B, 1                 ; RAM 0x30B = 0 (shoulder)

        ; function_073(n=6, ram=0x0200, rom=str_reboot)
        movlw   0x06
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        movlw   0x00
        movwf   POSTINC1, 0
        movlw   0x02
        movwf   POSTINC1, 0
        movlw   low str_reboot
        movwf   CRAM0, 0
        movlw   high str_reboot
        movwf   CRAM1, 0
        movlw   upper str_reboot
        movwf   CRAM2, 0
        movff   CRAM0, POSTINC1
        movff   CRAM1, POSTINC1
        movff   CRAM2, POSTINC1
        call    F073, 0
        movwf   CRAM3, 0
        movlw   0x07
        subwf   FSR1L, 1, 0
        movf    CRAM3, 0, 0
        iorlw   0x00
        bnz     pcr_return

        ; 7th character at RAM 0x0206 must be a terminator
        movlw   0x06
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        bz      pcr_match
        sublw   0x0D
        bz      pcr_match
        movf    INDF0, 0, 0
        sublw   0x0A
        bnz     pcr_return

pcr_match:
        ; function_076(dst=0x0200, src=str_start): body = "start reboot"
        movlw   low str_start
        movwf   CRAM0, 0
        movlw   high str_start
        movwf   CRAM1, 0
        movlw   upper str_start
        movwf   CRAM2, 0
        movff   CRAM0, POSTINC1
        movff   CRAM1, POSTINC1
        movff   CRAM2, POSTINC1
        movlw   0x00
        movwf   POSTINC1, 0
        movlw   0x02
        movwf   POSTINC1, 0
        call    F076, 0
        movlw   0x05
        subwf   FSR1L, 1, 0

        call    F056, 0                 ; send SMS to sender (0x02AA)

        ; save sender number RAM 0x02AA.. -> EEPROM 0xD5.. (max 12 bytes incl NUL)
        movlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    PRODL, 0                ; i = 0
pcr_save_loop:
        movf    INDF0, 0, 0
        movwf   POSTINC1, 0             ; push data
        movf    PRODL, 0, 0
        addlw   EE_NUM
        movwf   POSTINC1, 0             ; push addr
        clrf    POSTINC1, 0             ; push 0x00
        call    F006, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    INDF0, 0, 0
        bz      pcr_save_done           ; NUL written -> done
        incf    PRODL, 1, 0
        incf    FSR0L, 1, 0
        movf    PRODL, 0, 0
        sublw   0x0C
        bnz     pcr_save_loop
pcr_save_done:
        ; set flag last: function_006(data=0xA5, addr=0xD4)
        movlw   MAGIC
        movwf   POSTINC1, 0
        movlw   EE_FLAG
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        call    F006, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0

        reset                           ; PIC18 RESET instruction (0x00FF)

pcr_return:
        movlb   0x03                    ; BSR = 3 as the shoulder left it
        return

; ---------------------------------------------------------------------------
; patch_boot_completed: hook C (0x01D8C) in main init block.
; Shoulder: call function_003 first.
; If EEPROM flag 0xD4 == 0xA5: clear flag, restore number to RAM 0x02AA,
; and if it starts with a digit, send "reboot completed" via function_056.
; ---------------------------------------------------------------------------
patch_boot_completed:
        call    F003, 0                 ; shoulder: UART1 receive flush
        call    FCLEAR, 0               ; v2: boot completed -> clear abnormal-stop counter (EEPROM 0xE1)

        ; if function_007(0xD4) != 0xA5: return
        movlw   EE_FLAG
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        call    F007, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        xorlw   MAGIC
        bnz     pbc_return

        ; clear flag first: function_006(data=0x00, addr=0xD4)
        clrf    POSTINC1, 0
        movlw   EE_FLAG
        movwf   POSTINC1, 0
        clrf    POSTINC1, 0
        call    F006, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0

        ; restore number EEPROM 0xD5.. -> RAM 0x02AA.. (max 12 bytes)
        movlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    PRODL, 0                ; i = 0
pbc_rd_loop:
        movf    PRODL, 0, 0
        addlw   EE_NUM
        movwf   POSTINC1, 0             ; push addr
        clrf    POSTINC1, 0             ; push 0x00
        call    F007, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movwf   INDF0, 0                ; store byte (W preserved over pops)
        movf    INDF0, 0, 0
        bz      pbc_restored            ; NUL restored -> done
        incf    PRODL, 1, 0
        incf    FSR0L, 1, 0
        movf    PRODL, 0, 0
        sublw   0x0C
        bnz     pbc_rd_loop
pbc_restored:
        ; first byte must be a digit '0'..'9'
        movlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x39                    ; '9': C=0 if W > '9'
        bnc     pbc_return
        movf    INDF0, 0, 0
        sublw   0x2F                    ; '0'-1: C=1 if W < '0'
        bc      pbc_return

        ; function_076(dst=0x0200, src=str_completed)
        movlw   low str_completed
        movwf   CRAM0, 0
        movlw   high str_completed
        movwf   CRAM1, 0
        movlw   upper str_completed
        movwf   CRAM2, 0
        movff   CRAM0, POSTINC1
        movff   CRAM1, POSTINC1
        movff   CRAM2, POSTINC1
        movlw   0x00
        movwf   POSTINC1, 0
        movlw   0x02
        movwf   POSTINC1, 0
        call    F076, 0
        movlw   0x05
        subwf   FSR1L, 1, 0

        call    F056, 0                 ; send "reboot completed"

pbc_return:
        movlb   0x02                    ; BSR as in the original flow at hook C
        return

; ---------------------------------------------------------------------------
str_reboot:
        db      "reboot", 0
str_start:
        db      "start reboot", 0
str_completed:
        db      "reboot completed", 0

        end
