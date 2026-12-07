; TaxiCall G3 v4 patch (PIC18F8722, MPLAB C18 firmware)
; SMS clear fix, layered on v1 (SMS reboot) + v2 (auto recovery).
; Placed at program memory 0x6300 (v2 blocks end at 0x62E3).
; See v4-report.md for the full design rationale.
;
; Problem: function_056 ends every successful reply with AT+CMGD=1,4
; (delete ALL). If other UNREAD messages are queued behind the one being
; processed, they are deleted unprocessed (real incident: a queued
; "reboot" was wiped by the CMGD trailing a queued "rdmem" reply).
;
; Fix, three parts:
;  (1) Capture the +CMGL index of the message function_045 reads
;      (the original code streams the header and discards the index).
;  (2) Replace the CMGD=1,4 inside function_056 with CMGD=<index>,
;      deleting only the message that was just processed/replied to.
;      Fallback to the original delete-all when no valid index exists.
;  (3) Wrap the consumer's function_055 call: after an activation that
;      actually reached the parser, delete the processed message by
;      index if no reply was sent (reply-less paths), and re-run
;      function_055 (max 4 activations per consumer fire) so a queued
;      backlog drains in one fire - with exactly one state-0 drop
;      afterwards, as in the original single activation.
;
; Patch RAM: 0x2F8-0x2FF (bank 2). Verified unreferenced by the original
; firmware (full operand scan done for v3; re-checked against
; TaxiCallG3-v2.dis). No EEPROM use.
;
; BSR discipline: every routine saves BSR to PBSR via movff (BSR
; independent) on entry and restores it before returning, except
; patch_055_wrap whose caller (consumer at 0x28B2) re-issues movlb 0x2
; immediately after the call, exactly as it does for function_055.
; The inner routines never nest inside each other (055_wrap does not
; save BSR), so a single PBSR byte is sufficient.

        list    p=18f8722

F002    equ     0x0222
F004    equ     0x0292
F039    equ     0x2990
F046    equ     0x2E12
F055    equ     0x478A
F060    equ     0x5264
F061    equ     0x52A4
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

; patch RAM (bank 2 offsets, used with BSR=2 and banked addressing ",1")
PIDX0   equ     0xF8            ; 0x2F8 index digit 1 (ASCII)
PIDX1   equ     0xF9            ; 0x2F9 index digit 2 (ASCII)
PIDX2   equ     0xFA            ; 0x2FA always 0 (NUL terminator slot)
PIDXLEN equ     0xFB            ; 0x2FB 0=none, 1/2=digits, 0xFF=overflow(>=3 digits)
PMIRROR equ     0xFC            ; 0x2FC quote counter mirror of function_045 header scan
PFLAGS  equ     0xFD            ; 0x2FD bit0=parser reached (sys B), bit1=reply sent (cmgd ran)
PBSR    equ     0xFE            ; 0x2FE saved BSR (movff full address 0x02FE)
PDCNT   equ     0xFF            ; 0x2FF drain counter

        org     0x6300

; ---------------------------------------------------------------------------
; patch_045_pre: hook H1 at 0x02C7E (function_045, the "call function_060"
; that sends AT+CMGL="REC UNREAD"). Resets all per-read capture state,
; then shoulders the original call with the caller's BSR/args untouched.
; Called from both system A (function_054) and system B (function_055);
; the state is only consumed by system B paths and patch_cmgd.
; ---------------------------------------------------------------------------
patch_045_pre:
        movff   0xFE0, 0x02FE           ; save BSR (movff is BSR independent)
        movlb   0x02
        clrf    PIDX0, 1
        clrf    PIDX1, 1
        clrf    PIDX2, 1
        clrf    PIDXLEN, 1
        clrf    PMIRROR, 1
        clrf    PFLAGS, 1
        movff   0x02FE, 0xFE0           ; restore BSR for the shoulder call
        call    F060, 0                 ; shoulder: send CMGL (args pushed by caller)
        return

; ---------------------------------------------------------------------------
; patch_idx_char: hook H2 at 0x02D5C (the "call function_002" inside
; function_045's header remainder scan, label_586). Shoulders the char
; fetch, then mirrors the quote counting: digits seen while the quote
; count is still 0 are the +CMGL index (the header is
;   +CMGL: <idx>,"REC UNREAD","<sender>",,...)
; and are accumulated as an ASCII string into PIDX0.. (max 2 digits;
; a 3rd digit invalidates the capture -> callers fall back safely).
; Returns W = the fetched char, BSR and caller state preserved.
; Uses PRODL/FSR0 as scratch: in that loop the original code always
; re-sets FSR0 before use and only writes PRODL before reading it.
; ---------------------------------------------------------------------------
patch_idx_char:
        movff   0xFE0, 0x02FE           ; save entry BSR before the shoulder call
        call    F002, 0                 ; shoulder: W = char
        movlb   0x02
        movwf   PRODL, 0                ; stash char (ACCESS bank)
        movlw   0x22                    ; '"'
        subwf   PRODL, 0, 0
        bz      pic_quote
        movf    PMIRROR, 0, 1
        bnz     pic_out                 ; past first quote: not the index
        movf    PIDXLEN, 0, 1
        sublw   0xFF
        bz      pic_out                 ; capture already invalidated
        movf    PRODL, 0, 0
        sublw   0x39                    ; '9'
        bnc     pic_out                 ; char > '9'
        movf    PRODL, 0, 0
        sublw   0x2F                    ; '0'-1
        bc      pic_out                 ; char < '0'
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      pic_many                ; 3rd digit: index >= 100, give up
        movf    PIDXLEN, 0, 1           ; FSR0 = 0x2F8 + len
        addlw   0xF8
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    PIDXLEN, 1, 1
        bra     pic_out
pic_many:
        movlw   0xFF
        movwf   PIDXLEN, 1
        bra     pic_out
pic_quote:
        incf    PMIRROR, 1, 1
pic_out:
        movf    PRODL, 0, 0             ; W = char (as function_002 left it)
        movff   0x02FE, 0xFE0           ; restore BSR
        return

; ---------------------------------------------------------------------------
; patch_046_wrap: hook H3 at 0x048A0 (system B's "call function_046").
; Shoulders the body read; on success (W == 0) the parser is about to
; run, so set PFLAGS bit0 ("a message was actually processed").
; W and BSR are preserved for the caller.
; ---------------------------------------------------------------------------
patch_046_wrap:
        movff   0xFE0, 0x02FE
        call    F046, 0                 ; shoulder: W = result
        movwf   PRODL, 0                ; stash result
        iorlw   0x00
        bnz     p46_out
        movlb   0x02
        bsf     PFLAGS, 0, 1            ; parser reached
p46_out:
        movf    PRODL, 0, 0             ; W = result restored
        movff   0x02FE, 0xFE0
        return

; ---------------------------------------------------------------------------
; pcm_check: validate the captured index.
; Entry: BSR = 2. Returns with Z = 1 if valid (PIDXLEN is 1 or 2, the
; digit bytes are ASCII digits, and the byte after them is NUL).
; Uses W and FSR0. Callers test with bnz right after the call.
; ---------------------------------------------------------------------------
pcm_check:
        movf    PIDXLEN, 0, 1
        sublw   0x01
        bz      pck_len_ok
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      pck_len_ok
        bra     pck_ng
pck_len_ok:
        movf    PIDX0, 0, 1
        sublw   0x39
        bnc     pck_ng
        movf    PIDX0, 0, 1
        sublw   0x2F
        bc      pck_ng
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     pck_nul
        movf    PIDX1, 0, 1
        sublw   0x39
        bnc     pck_ng
        movf    PIDX1, 0, 1
        sublw   0x2F
        bc      pck_ng
pck_nul:
        movf    PIDXLEN, 0, 1           ; FSR0 = 0x2F8 + len -> terminator
        addlw   0xF8
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0             ; Z = 1 iff terminator is NUL
        return
pck_ng:
        iorlw   0x01                    ; force Z = 0
        return

; ---------------------------------------------------------------------------
; pcm_delete: send AT+CMGD=<captured index> and drain the response the
; same way function_039 does (read to CR with 0x2DB=0xFF timeout, then
; function_004 for the OK line). Entry: BSR = 2, index already valid.
; The command is built in RAM 0x0323 (the shared line buffer, exactly
; like function_039 uses it). Returns W = function_004 result.
; ---------------------------------------------------------------------------
pcm_delete:
        ; function_076(dst=0x0323, src=str_cmgd_eq): body = "AT+CMGD="
        movlw   low str_cmgd_eq
        movwf   CRAM0, 0
        movlw   high str_cmgd_eq
        movwf   CRAM1, 0
        movlw   upper str_cmgd_eq
        movwf   CRAM2, 0
        movff   CRAM0, POSTINC1
        movff   CRAM1, POSTINC1
        movff   CRAM2, POSTINC1
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F076, 0
        movlw   0x05
        subwf   FSR1L, 1, 0
        ; append the captured digits at 0x032B..
        movlw   0x2B
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PIDX0, 0, 1
        movwf   INDF0, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     pdel_cr
        incf    FSR0L, 1, 0
        movf    PIDX1, 0, 1
        movwf   INDF0, 0
pdel_cr:
        incf    FSR0L, 1, 0
        movlw   0x0D
        movwf   INDF0, 0
        incf    FSR0L, 1, 0
        clrf    INDF0, 0
        ; function_061(0x0323): send the command line
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F061, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        ; drain one line (to CR), timeout 0x2DB = 0xFF, as function_039
        movlb   0x02
        setf    0xDB, 1                 ; RAM 0x2DB = 0xFF
pdel_rd:
        movlb   0x02
        movf    0xDB, 0, 1
        bz      pdel_ok
        call    F002, 0
        sublw   0x0D
        bnz     pdel_rd
pdel_ok:
        call    F004, 0                 ; OK wait; W = result
        return

; ---------------------------------------------------------------------------
; patch_cmgd: hook H4 at 0x04FCE (the "call function_039" at the end of
; function_056's CMGS-success path). Marks "a reply was sent", then:
;   valid index   -> delete only that message (pcm_delete)
;   invalid index -> tail-jump to function_039 (original delete-all),
;                    which covers contexts with no captured message
;                    (e.g. the boot-time "reboot completed" send).
; ---------------------------------------------------------------------------
patch_cmgd:
        movff   0xFE0, 0x02FE
        movlb   0x02
        bsf     PFLAGS, 1, 1            ; a reply went out via function_056
        call    pcm_check
        bnz     pcm_all
        call    pcm_delete
        movff   0x02FE, 0xFE0
        return
pcm_all:
        movff   0x02FE, 0xFE0
        goto    F039                    ; original delete-all, returns to caller

; ---------------------------------------------------------------------------
; patch_cmgd_strict: for patch_055_wrap. Deletes the captured message
; only if the index is valid; otherwise does nothing (never delete-all:
; an unprocessed queued message must never be wiped from here).
; Does not touch the reply flag.
; ---------------------------------------------------------------------------
patch_cmgd_strict:
        movff   0xFE0, 0x02FE
        movlb   0x02
        call    pcm_check
        bnz     pcs_out
        call    pcm_delete
pcs_out:
        movff   0x02FE, 0xFE0
        return

; ---------------------------------------------------------------------------
; patch_055_wrap: hook H5 at 0x028B2 (the consumer's "call function_055").
; Runs function_055; while the activation actually processed a message
; (PFLAGS bit0, set by patch_046_wrap), first make sure that message is
; deleted - by index via patch_cmgd_strict - when no reply was sent
; (PFLAGS bit1 clear; replies already deleted it inside function_056),
; then run function_055 again for the next queued message.
; At most 4 activations per consumer fire; leftover messages stay
; UNREAD and are picked up by the next +CMTI, in order.
; The consumer's post-call sequence (and the single state-0 drop in
; label_541) runs once, after this wrapper returns - unchanged.
; ---------------------------------------------------------------------------
patch_055_wrap:
        movlb   0x02
        clrf    PDCNT, 1
pwrap_loop:
        call    F055, 0
        movlb   0x02                    ; function_055 exit BSR is not fixed
        btfss   PFLAGS, 0, 1
        bra     pwrap_done              ; nothing processed: queue empty/done
        btfsc   PFLAGS, 1, 1
        bra     pwrap_cnt               ; reply sent: already deleted by index
        call    patch_cmgd_strict       ; reply-less: delete processed msg
pwrap_cnt:
        movlb   0x02
        incf    PDCNT, 1, 1
        movf    PDCNT, 0, 1
        sublw   0x03
        bnc     pwrap_done              ; 4 activations done: stop
        bra     pwrap_loop
pwrap_done:
        movlb   0x02                    ; consumer re-issues movlb 0x2 anyway
        return

; ---------------------------------------------------------------------------
str_cmgd_eq:
        db      "AT+CMGD=", 0

        end
