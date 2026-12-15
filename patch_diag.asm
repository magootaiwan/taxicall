; TaxiCall G3 DIAGNOSTIC patch (PIC18F8722, MPLAB C18 firmware)
; v8 verbatim plus the diag probe appended after the v8 strings
; (diag_f056, hook at 0x4E40). See diag-report.md. NOT a
; production version: for one-shot real-device diagnosis of the
; v9/v10 no-reply mechanism only.
; v7 plus the stream-alignment / no-silent-deletion redesign from
; v7-retrace.md section 7 (v7 real-device NG: replies stop at 2 per
; firing, 2nd-activation reboot never fires; discrimination Q1/Q2
; supported the module-response-delay trigger: Q1 10 s interval x3
; returned 3 replies twice, Q2 reboot failed up to R+8 and fired at
; R+10). Layered on v1+v2+v4+v5+v6+v7. Placed at 0x64B0, replacing
; the patch7 block in place. See v8-report.md.
;
; v8 changes:
;  1. function_045 scan rebuilt (patch8_scan, hook at 0x2C86):
;     line-unit scan with per-LF reset, header found by line-head
;     "+CMGL", pre-lines skipped per line (+CMTI counted into
;     0x2BA/bit2), OK/ERROR line consumed through LF (result 1),
;     header parsed from the stored line (index + sender capture,
;     sender >11 digits -> result 4). Budget out -> result 5.
;  2. Budget separation: the 045 response budget no longer starves
;     body reading; patch6_046_wrap reloads 0x2DB=0xFF before
;     function_046 (header parse is RAM-only in patch8_scan).
;  3. Deletion only on a NORMAL read (046 result 0, or result 2
;     LF-terminated, or result 4; valid captured index; drain
;     ended at OK; body not a URC/protocol line; result 2 with
;     budget exhausted is truncated = abnormal). Abnormal reads
;     are neutralized (body[0]=LF, body[1]=0) so hook/walk never
;     act on them, and are re-read (max 4 per firing). A normal
;     read with no hook/walk reaction is deleted only after a
;     second identical normal read (index+length+body[0..2]
;     fingerprint). Reply-time CMGD (patch8_cmgd) likewise
;     deletes only on a normal read. A message that reads
;     abnormally 8 times in total (poison purge bound) is
;     strict-deleted so refires stay bounded.
;  4. Alignment retries extended to 3; on abnormal wrap exit the
;     consumer tail (patch8_ctail) keeps 0x2BA and reloads the
;     display timer (1055 ticks) to reserve a refire in ~25 s.
;  5. M1 REC READ sweep: after the UNREAD phase ends, the wrap
;     switches 045_pre to AT+CMGL="REC READ" and processes the
;     read residue under the same normal-read rules.
;  6. M2: protocol-body detection extended (any '+'-initial body,
;     RING/NO CARRIER/BUSY/NO ANSWER/CONNECT/ERROR/OK-exact,
;     "AT+"/"AT*" prefixes, digit+comma header tail, CR/LF-only).
;     The v6/v7 strike quarantine is subsumed by the abnormal
;     re-read path; PSTRIKE now holds the fingerprint index.
;  7. F056 completion collection: on mismatch, reset the
;     collection index and return to the '+' wait (patch8_f056_fix)
;     instead of recollecting into a stuck buffer head.
;  M3 (E-path counter readback verify) is NOT included: P5 proved
;  the counter healthy; retrace section 7.2 allows omission.
;
; Patch RAM: v7 RAM plus fingerprint bytes at 0x02A2-0x02A7
; (between the body buffer, whose highest write is buffer[161] =
; 0x02A1, and the sender buffer at 0x02AA; no banked/movff
; references in the v7 image, FSR reachability checked: F046 max
; 0x02A1, sender min 0x02AA, report generation writes 0x0200
; sequentially but only on reply activations where fingerprint
; state is cleared anyway; ISRs do not touch 0x02A2-0x02A7):
;   FP_LEN   0x02A2  fingerprint body length (0x2BB at read)
;   FP_B0    0x02A3  fingerprint body[0]
;   FP_B1    0x02A4  fingerprint body[1]
;   FP_B2    0x02A5  fingerprint body[2]
;   FP_STATE 0x02A6  bits0-3 abnormal-read total, bit4 normal seen
;   ABN_SNAP 0x02A7  abnormal total snapshot at firing entry
;   PSTRIKE  0x02B7  fingerprint index (numeric, 0xFF = none,
;                    0xFE = invalid-index abnormal bucket)
;
; PFLAGS (0x2FD) bits (v8 semantics):
;   0 = REC READ phase (M1), 1 = reply sent & deleted,
;   2 = +CMTI seen (drain or 045 scan), 3 = drain aborted,
;   4 = abnormal read this activation (neutralized),
;   5 = normal read this activation,
;   6 = 046 consumed a line (result in {0,2,4}),
;   7 = refire requested (consumer tail keeps 0x2BA).
; patch6_045_pre preserves bits 7,1,0 across its clear; the wrap
; clears bits 7,0 at firing entry and bit1 per activation.

        list    p=18f8722

F002    equ     0x0222          ; UART1 ring read (W=char or 0)
F003    equ     0x0262          ; UART1 ring clear (called with BSR=2)
F004    equ     0x0292          ; OK-line wait (W=1 if OK)
F012    equ     0x0928          ; 25x red blink error signal
F046    equ     0x2E12          ; SMS body read
F055    equ     0x478A          ; SMS processing (system B)
F056    equ     0x4E40          ; SMS send
F060    equ     0x5264          ; send ROM string
F_TX    equ     0x5224          ; send one char (arg on FSR1 stack)
F_GETSP equ     0x0D68          ; CLVL getter
PCM_CHECK equ   0x6386          ; v4: validate captured index (BSR=2, Z=valid)
PCM_STRICT equ  0x6456          ; v4: delete captured message iff index valid
PBOOT   equ     0x60C4          ; v1: patch_boot_completed

POSTDEC1 equ    0xFE5
POSTINC1 equ    0xFE6
POSTINC0 equ    0xFEE
FSR0L   equ     0xFE9
FSR0H   equ     0xFEA
INDF0   equ     0xFEF
PRODL   equ     0xFF3
PRODH   equ     0xFF4
TABLAT  equ     0xFF5
TBLPTRL equ     0xFF6
TBLPTRH equ     0xFF7
TBLPTRU equ     0xFF8
FSR1L   equ     0xFE1
FSR1H   equ     0xFE2
PLUSW1  equ     0xFE3
PREDEC1 equ     0xFE4
PORTA   equ     0xF80
LATA    equ     0xF89
BSR     equ     0xFE0

; patch RAM (bank 2 offsets, used with BSR=2 and banked addressing ",1")
PIDX0   equ     0xF8            ; 0x2F8 index digit 1 (ASCII)
PIDX1   equ     0xF9            ; 0x2F9 index digit 2 (ASCII)
PIDX2   equ     0xFA            ; 0x2FA NUL terminator slot
PIDXLEN equ     0xFB            ; 0x2FB index length / 0xFF invalid
PMIRROR equ     0xFC            ; 0x2FC v4 quote mirror; v6: drain line cnt /
                                ;       reboot-send round counter (dead after 045)
PFLAGS  equ     0xFD            ; 0x2FD flags (see header)
PBSR    equ     0xFE            ; 0x2FE saved BSR (movff full address 0x02FE)
PDCNT   equ     0xFF            ; 0x2FF wrap iteration counter
P046RES equ     0xB6            ; 0x02B6 function_046 result
PSTRIKE equ     0xB7            ; 0x02B7 quarantined index (0xFF = none)
P056STAT equ    0xD3            ; 0x02D3 056 send-confirmed flag
P2DB    equ     0xDB            ; 0x2DB wait budget (ISR decrements)
P2BA    equ     0xBA            ; 0x2BA SMS-check request count
P2BC    equ     0xBC            ; 0x2BC sender length
P2BB    equ     0xBB            ; 0x2BB body length
FP_LEN  equ     0xA2            ; 0x02A2 fingerprint length
FP_B0   equ     0xA3            ; 0x02A3 fingerprint body[0]
FP_B1   equ     0xA4            ; 0x02A4 fingerprint body[1]
FP_B2   equ     0xA5            ; 0x02A5 fingerprint body[2]
FP_STATE equ    0xA6            ; 0x02A6 abnormal total + normal-seen
ABN_SNAP equ    0xA7            ; 0x02A7 abnormal total at firing entry
PCM_DELETE equ  0x63C4          ; v4: delete captured message (BSR=2)

; --- diag probe (appended; v8 code above is byte-identical) ---
F061    equ     0x52A4          ; send RAM string
F076    equ     0x56A8          ; copy ROM string to RAM
FSR2L   equ     0xFD9
; diag RAM in bank 4 (0x0400-0x042B; free in stock/v8 per the
; v9 three-way scan; used with BSR=4 and banked addressing ",1")
D_U1    equ     0x00            ; REC UNREAD count (1st listing)
D_U1I   equ     0x01            ;   first index (0xFF = none)
D_U1S   equ     0x02            ;   first header stat code char
D_U1B   equ     0x03            ; REC UNREAD count (2nd listing)
D_R1    equ     0x04            ; REC READ count (before CMGR)
D_R1I   equ     0x05            ;   first index
D_R1S   equ     0x06            ;   first header stat code char
D_U2    equ     0x07            ; REC UNREAD count (after CMGR)
D_R2    equ     0x08            ; REC READ count (after CMGR)
D_TGT   equ     0x09            ; CMGR target index (0xFF = none)
D_CLS   equ     0x0A            ; CMGR response class char
D_TERM  equ     0x0B            ; CMGR terminator char
D_SLEN  equ     0x0C            ; CMGR header sender digit count
D_NSLEN equ     0x0D            ; normal-processing sender length
D_PIDX  equ     0x0E            ; processed index numeric (0xFF = ?)
D_MODE  equ     0x0F            ; collect mode: 0 list, 1 CMGR
D_CNT   equ     0x10            ; collect: header count
D_FIDX  equ     0x11            ; collect: first index
D_FSTAT equ     0x12            ; collect: first stat code char
D_LINES equ     0x13            ; collect: line count
D_LLEN  equ     0x14            ; current line length
D_TMP   equ     0x15
D_TMP2  equ     0x16
D_STAGE equ     0x17            ; CMGR stage 0/1/2
D_QCNT  equ     0x18            ; quote count (sender parse)
D_HDR   equ     0x20            ; CMGR first line, 6 chars 0x20-0x25
D_BOD   equ     0x26            ; CMGR body line, 6 chars 0x26-0x2B

        org     0x64B0

; ---------------------------------------------------------------------------
; patch6_045_pre: hook H1 at 0x02C7E (function_045's CMGL send).
; v8: clears index capture, preserves PFLAGS bits 7 (refire), 1
; (reply sent) and 0 (REC READ phase) across the clear, and in
; the REC READ phase rewrites the stacked F060 string pointer
; (low at FSR1-2, high at FSR1-1) to str_cmgl_read before
; shouldering the send. FSR0 is scratch here (function_045 and
; function_060 do not rely on it across this call).
; ---------------------------------------------------------------------------
patch6_045_pre:
        movff   BSR, 0x02FE
        movlb   0x02
        clrf    PIDX0, 1
        clrf    PIDX1, 1
        clrf    PIDX2, 1
        clrf    PIDXLEN, 1
        clrf    PMIRROR, 1
        movf    PFLAGS, 0, 1
        andlw   0x83                    ; keep refire+sent+phase
        movwf   PFLAGS, 1
        btfss   PFLAGS, 0, 1
        bra     p8pre_send
        movff   FSR1L, FSR0L            ; FSR0 = FSR1
        movff   FSR1H, FSR0H
        movlw   0xFF
        addwf   FSR0L, 1, 0             ; FSR0 = FSR1-1 (ptr high)
        movlw   0xFF
        addwfc  FSR0H, 1, 0
        movlw   high str_cmgl_read
        movwf   INDF0, 0
        movlw   0xFF
        addwf   FSR0L, 1, 0             ; FSR0 = FSR1-2 (ptr low)
        movlw   0xFF
        addwfc  FSR0H, 1, 0
        movlw   low str_cmgl_read
        movwf   INDF0, 0
p8pre_send:
        movff   0x02FE, BSR
        call    F060, 0
        return

; ---------------------------------------------------------------------------
; patch8_scan: hook at 0x02C86 (function_045 budget load). Replaces
; function_045's loop1/loop2/capture/scan (0x2C86-0x2DF8) with a
; line-unit scan; the caller at 0x2C8A branches to the original
; exit at 0x2DFA with W = result. Entry: F045 frame active (FSR1
; frame preserved; this routine uses FSR0/PRODH/PRODL/PMIRROR and
; patch RAM only). Returns W: 0 header captured, 1 OK/ERROR line
; reached (consumed through LF), 4 sender >11 digits (0x2BC=0),
; 5 budget out / malformed header. Also stores the result in
; P046RES so the wrap can tell 045-only outcomes apart.
; Line store: first 80 chars at 0x0323, count in PRODH (saturates
; 255). Phase budget 255 ticks, reloaded to 100 after each
; completed non-header line; 48-line cap -> result 5.
; ---------------------------------------------------------------------------
patch8_scan:
        movff   BSR, 0x02FE
        movlb   0x02
        clrf    PMIRROR, 1              ; completed-line count
        movlw   0xFF
        movwf   P2DB, 1                 ; phase budget
p8s_line:
        clrf    PRODH, 0                ; char count
p8s_rd:
        clrwdt
        movf    P2DB, 0, 1
        bnz     p8s_rd2
        goto    p8s_res5
p8s_rd2:
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p8s_rd
        sublw   0x0A                    ; LF?
        bz      p8s_eol
        movf    PRODH, 0, 0
        sublw   0x4F                    ; store while count < 80
        bnc     p8s_cnt                 ; count >= 80: no store
        movf    PRODH, 0, 0
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p8s_cnt:
        movf    PRODH, 0, 0
        sublw   0xFF
        bz      p8s_rd                  ; count saturated
        incf    PRODH, 1, 0
        bra     p8s_rd
p8s_eol:
        movff   PRODH, POSTINC1         ; guard count (p6_prefix eats it)
        ; +CMGL header?
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x04
        bc      p8s_notgl               ; count < 5
        movlw   low str_cmgl
        movwf   TBLPTRL, 0
        movlw   high str_cmgl
        movwf   TBLPTRH, 0
        movlw   upper str_cmgl
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p8s_header
p8s_notgl:
        ; +CMTI?
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x04
        bc      p8s_notti
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p8s_notti
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
        bra     p8s_next
p8s_notti:
        ; OK exact (count 2 "OK" or count 3 "OK" CR)?
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x02
        bz      p8s_okchk
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x03
        bnz     p8s_errchk
        movlw   0x25
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bnz     p8s_errchk
p8s_okchk:
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x4F                    ; 'O'
        bnz     p8s_errchk
        movf    INDF0, 0, 0
        sublw   0x4B                    ; 'K'
        bnz     p8s_errchk
        bra     p8s_res1
p8s_errchk:
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x04
        bc      p8s_cme
        movlw   low str_error
        movwf   TBLPTRL, 0
        movlw   high str_error
        movwf   TBLPTRH, 0
        movlw   upper str_error
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p8s_cme
        goto    p8s_res1
p8s_cme:
        movlw   0xFF
        movf    PLUSW1, 0, 0
        sublw   0x03
        bc      p8s_next
        movlw   low str_cme
        movwf   TBLPTRL, 0
        movlw   high str_cme
        movwf   TBLPTRH, 0
        movlw   upper str_cme
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bnz     p8s_cms
        goto    p8s_res1
p8s_cms:
        movlw   low str_cms
        movwf   TBLPTRL, 0
        movlw   high str_cms
        movwf   TBLPTRH, 0
        movlw   upper str_cms
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p8s_res1
p8s_next:
        movff   PREDEC1, PRODH          ; pop guarded count
        movlb   0x02
        incf    PMIRROR, 1, 1
        movf    PMIRROR, 0, 1
        sublw   0x30                    ; 48 lines
        bz      p8s_res5
        movlw   0x64                    ; reload 100 ticks per line
        movwf   P2DB, 1
        bra     p8s_line
p8s_header:
        movff   PREDEC1, PRODH          ; pop guarded count
        ; parse stored line from offset 5: quote count in PRODL,
        ; sender digits to 0x02AA (0x2BC length), index digits
        ; before first quote to PIDX (H2 rules). FSR0 walks the
        ; stored line; stores divert FSR0 under a push/pop guard.
        movlb   0x02
        clrf    P2BC, 1
        clrf    PRODL, 0                ; quote count
        movlw   0x28                    ; FSR0 = 0x0328 (offset 5)
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        sublw   0x50
        bnc     p8s_pcnt                ; count >= 80: parse 75 chars
        movf    PRODH, 0, 0
        addlw   0xFB                    ; count - 5
        bra     p8s_pgo
p8s_pcnt:
        movlw   0x4B                    ; 75
p8s_pgo:
        movwf   PMIRROR, 1              ; parse chars remaining
p8s_ploop:
        movf    PMIRROR, 0, 1
        bz      p8s_pend
        movf    POSTINC0, 0, 0
        movwf   PRODH, 0                ; char (PRODH free now)
        decf    PMIRROR, 1, 1
        sublw   0x22                    ; '"'?
        bnz     p8s_pdig
        incf    PRODL, 1, 0             ; quote count++
        movf    PRODL, 0, 0
        sublw   0x04
        bz      p8s_pdone               ; quote >= 4: capture complete
        bra     p8s_ploop
p8s_pdig:
        movf    PRODH, 0, 0
        sublw   0x39
        bnc     p8s_ploop               ; char > '9'
        movf    PRODH, 0, 0
        sublw   0x2F
        bc      p8s_ploop                ; char < '0'
        movf    PRODL, 0, 0
        bz      p8s_pidx                 ; quote==0: index digit
        sublw   0x03
        bnz     p8s_ploop               ; quote 1/2: not sender field
        ; sender digit
        movf    P2BC, 0, 1
        sublw   0xFF
        bz      p8s_ploop               ; already overlong: skip digits
        movf    P2BC, 0, 1
        sublw   0x0B
        bz      p8s_pover               ; 12th digit: sender too long
        movff   FSR0L, POSTINC1         ; guard parse pointer
        movff   FSR0H, POSTINC1
        movf    P2BC, 0, 1
        addlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        movwf   INDF0, 0
        movff   PREDEC1, FSR0H
        movff   PREDEC1, FSR0L
        incf    P2BC, 1, 1
        bra     p8s_ploop
p8s_pover:
        movlw   0xFF
        movwf   P2BC, 1                 ; mark overlong (fixed below)
        bra     p8s_ploop
p8s_pidx:
        movf    PIDXLEN, 0, 1
        sublw   0xFF
        bz      p8s_ploop
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      p8s_pmany
        movff   FSR0L, POSTINC1         ; guard parse pointer
        movff   FSR0H, POSTINC1
        movf    PIDXLEN, 0, 1
        addlw   0xF8
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        movwf   INDF0, 0
        movff   PREDEC1, FSR0H
        movff   PREDEC1, FSR0L
        incf    PIDXLEN, 1, 1
        bra     p8s_ploop
p8s_pmany:
        movlw   0xFF
        movwf   PIDXLEN, 1
        bra     p8s_ploop
p8s_pend:
        ; stored line exhausted before quote>=4: malformed header
        bra     p8s_res5
p8s_pdone:
        movf    P2BC, 0, 1
        sublw   0xFF
        bz      p8s_res4
        movf    P2BC, 0, 1
        addlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    INDF0, 0                ; NUL-terminate sender
        movlw   0x00
        bra     p8s_out
p8s_res4:
        movlb   0x02
        clrf    P2BC, 1
        movlw   0x04
        bra     p8s_out
p8s_res1:
        movff   PREDEC1, PRODH          ; pop guarded count
        movlw   0x01
        bra     p8s_out
p8s_res5:
        movlw   0x05
p8s_out:
        movlb   0x02
        movwf   P046RES, 1              ; wrap reads 045-only outcomes
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_046_wrap: hooks H3 at 0x048A0 (system B) and H3b at 0x0434C
; (system A). v8: reloads the 046 budget (budget separation),
; shoulders function_046, runs the drain, then classifies the
; read as NORMAL (PFLAGS bit5) or ABNORMAL (bit4). Abnormal reads
; are neutralized (body[0]=LF, body[1]=0) so the reboot hook and
; the walk never act on them; the wrap re-reads instead.
; NORMAL = result in {0, 2 LF-terminated, 4} + valid captured
; index + drain ended at OK (bit3=0) + body not protocol-like.
; Result 2 with the budget exhausted is a truncated read
; (function_046 returns 2 for budget-out with length <= 3).
; Result 4 normal returns W=0 so F055 lets the walk process the
; 161-char prefix (F046 NUL-terminates at buffer[161]).
; W and BSR preserved for the caller (W=0 for result-4 normal).
; ---------------------------------------------------------------------------
patch6_046_wrap:
        movff   BSR, 0x02FE
        movlb   0x02
        setf    P2DB, 1                 ; budget separation: 046 reload
        call    F046, 0                 ; W = result
        movwf   PRODL, 0
        movlb   0x02
        clrf    P056STAT, 1             ; budget-out flag (drain
        movf    P2DB, 0, 1              ; rewrites 0x2DB, capture now)
        bnz     p8w_bok
        incf    P056STAT, 1, 1
p8w_bok:
        movlb   0x02
        movf    PRODL, 0, 0
        movwf   P046RES, 1
        bcf     PFLAGS, 5, 1            ; normal = 0
        bcf     PFLAGS, 4, 1            ; abnormal = 0
        bcf     PFLAGS, 6, 1            ; consumed = 0
        movf    P046RES, 0, 1
        bz      p8w_cons
        sublw   0x02
        bz      p8w_cons
        movf    P046RES, 0, 1
        sublw   0x04
        bnz     p8w_drain
p8w_cons:
        bsf     PFLAGS, 6, 1            ; result in {0,2,4}
p8w_drain:
        call    p6_drain                ; F-A' (BSR=2 in/out)
        movlb   0x02
        ; ---- classify ----
        movf    P046RES, 0, 1
        sublw   0x05
        bz      p8w_abn                 ; budget out
        btfss   PFLAGS, 6, 1
        bra     p8w_abn                 ; result not in {0,2,4}
        btfsc   PFLAGS, 3, 1
        bra     p8w_abn                 ; drain aborted
        call    PCM_CHECK               ; Z=1: captured index valid
        bnz     p8w_abn
        movf    P046RES, 0, 1
        sublw   0x02
        bnz     p8w_proto
        movf    P056STAT, 0, 1
        bnz     p8w_abn                 ; result2 + budget out: truncated
p8w_proto:
        call    p8_proto                ; Z=1: protocol-like body
        bz      p8w_abn
        bsf     PFLAGS, 5, 1            ; NORMAL read
        movf    P046RES, 0, 1
        sublw   0x04
        bnz     p8w_out
        clrw                            ; result4 normal: W=0 for walk
        bra     p8w_ret
p8w_abn:
        movlb   0x02
        bsf     PFLAGS, 4, 1            ; ABNORMAL read
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x0A                    ; LF: hook/walk end silently
        movwf   POSTINC0, 0
        clrf    INDF0, 0                ; NUL guard for strstr scans
p8w_out:
        movlb   0x02
        movf    P046RES, 0, 1           ; W = 046 result restored
p8w_ret:
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; p6_prefix: compare len bytes at FSR0 (caller-preset base) with the
; ROM pattern at TBLPTR (caller-preset). W = length on entry.
; Returns Z=1 on match. Clobbers FSR0 (advances), TBLPTR, TABLAT, W.
; Preserves PRODH/PRODL/PMIRROR/BSR. Caller checks length bounds.
; ---------------------------------------------------------------------------
p6_prefix:
        movwf   PRODL, 0                ; PRODL = remaining (temp; see below)
p6p_loop:
        movf    PRODL, 0, 0
        bz      p6p_match
        tblrd*+
        movf    TABLAT, 0, 0
        subwf   POSTINC0, 0, 0          ; W = [FSR0] - pattern char
        bnz     p6p_nomatch
        decf    PRODL, 1, 0
        bra     p6p_loop
p6p_match:
        iorlw   0x00                    ; Z=1 (W is 0 from decf path)
        return
p6p_nomatch:
        iorlw   0x01                    ; Z=0
        return

; NOTE: p6_prefix uses PRODL as its counter. Callers that hold state
; in PRODL across a prefix compare must not do so; the drain keeps
; its char in PRODL only within p6d_rd (not across classify calls),
; and p6_quar computes the numeric index after its prefix checks.

; ---------------------------------------------------------------------------
; p6_set_tbl: load TBLPTR from W=low, and the two following ROM bytes
; are NOT used; instead callers load TBLPTR inline via the macro-like
; sequence below. (Kept as inline code at call sites for clarity.)
; ---------------------------------------------------------------------------

; ---------------------------------------------------------------------------
; p6_drain: F-A' complete-read drain.
; Entry: BSR=2. Consumes the CMGL response remainder starting right
; after function_046's body line, until the terminating OK / ERROR
; line, a char-starved budget expiry, two mid-line budget expiries,
; or 48 lines. State machine:
;   EXPECT_HEADER: +CMGL -> EXPECT_BODY; +CMTI -> count, stay;
;                  OK / ERROR / +CME / +CMS -> end; else discard.
;   EXPECT_BODY:   +CMGL -> stay; +CMTI -> count, stay;
;                  else -> body consumed, EXPECT_HEADER.
; PRODH: bit7 state, bits5-4 mid-line timeout count, bits3-0 char
; count (saturates 15). PMIRROR: completed-line count.
; Sets PFLAGS bit2 (+CMTI seen) / bit3 (aborted).
; ---------------------------------------------------------------------------
p6_drain:
        movlb   0x02
        clrf    PMIRROR, 1
        clrf    PRODH, 0
        movf    P046RES, 0, 1           ; v7 plan E: result 4 stopped
        sublw   0x04                    ; mid-body-line, so the first
        bnz     p6d_line                ; residual line is body rest:
        bsf     PRODH, 7, 0             ; start in EXPECT_BODY
p6d_line:
        movlw   0x32                    ; 50 ticks per line
        movwf   P2DB, 1
        movlw   0xF0
        andwf   PRODH, 1, 0             ; char count = 0 (keep state/tocnt)
p6d_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      p6d_timeout
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p6d_rd                  ; no char yet
        sublw   0x0A                    ; LF?
        bz      p6d_eol
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x07
        bnc     p6d_nostore             ; count >= 8: prefix store full
        movf    PRODH, 0, 0
        andlw   0x0F
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p6d_nostore:
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x0F
        bz      p6d_rd                  ; count saturated at 15
        incf    PRODH, 1, 0
        bra     p6d_rd
p6d_timeout:
        movf    PRODH, 0, 0
        andlw   0x0F
        bz      p6d_abort               ; no chars at all: stream quiet
        call    p6d_partial             ; partial-line classify
        movlw   0x10
        addwf   PRODH, 1, 0             ; mid-line timeout count++
        movf    PRODH, 0, 0
        andlw   0x30
        sublw   0x20
        bz      p6d_abort               ; second mid-line timeout
        bra     p6d_line
p6d_abort:
        movlb   0x02
        bsf     PFLAGS, 3, 1
        return
p6d_eol:
        call    p6d_classify            ; W=1: drain end
        iorlw   0x00
        bnz     p6d_end
        movlb   0x02
        incf    PMIRROR, 1, 1
        movf    PMIRROR, 0, 1
        sublw   0x30                    ; 48 lines
        bz      p6d_abort
        bra     p6d_line
p6d_end:
        return

; p6d_partial: classify a partial line (mid-line timeout). Only
; +CMGL / +CMTI prefixes are honored. Entry BSR=2. Clobbers W/FSR0.
p6d_partial:
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x04
        bc      p6dp_out                ; v7 plan A: count < 5: cannot match
                                        ; (v6 had bnc: guard inverted)
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6dp_cmti
        movlw   low str_cmgl
        movwf   TBLPTRL, 0
        movlw   high str_cmgl
        movwf   TBLPTRH, 0
        movlw   upper str_cmgl
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6dp_out
        bsf     PRODH, 7, 0             ; header seen -> EXPECT_BODY
        return
p6dp_cmti:
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
p6dp_out:
        return

; p6d_classify: classify a complete line. Entry BSR=2.
; Returns W=1 if the drain ends (OK/ERROR-class line in EXPECT_HEADER),
; else W=0. Updates PRODH state bit and +CMTI accounting.
p6d_classify:
        ; +CMTI first (both states)
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x04
        bc      p6dc_notcmti            ; v7 plan A: count < 5 skips compare
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6dc_notcmti
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
        retlw   0x00
p6dc_notcmti:
        ; +CMGL?
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x04
        bc      p6dc_notcmgl            ; v7 plan A: count < 5 skips compare
        movlw   low str_cmgl
        movwf   TBLPTRL, 0
        movlw   high str_cmgl
        movwf   TBLPTRH, 0
        movlw   upper str_cmgl
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6dc_notcmgl
        bsf     PRODH, 7, 0             ; -> EXPECT_BODY (or stay)
        retlw   0x00
p6dc_notcmgl:
        btfsc   PRODH, 7, 0
        bra     p6dc_body               ; EXPECT_BODY: body consumed
        ; EXPECT_HEADER: OK exact?
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x02
        bz      p6dc_ok2
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x03
        bnz     p6dc_errchk
        movlw   0x25
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0             ; [0x325] must be CR
        sublw   0x0D
        bnz     p6dc_errchk
        bra     p6dc_okchk
p6dc_ok2:
p6dc_okchk:
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x4F                    ; 'O'
        bnz     p6dc_errchk
        movf    INDF0, 0, 0
        sublw   0x4B                    ; 'K'
        bnz     p6dc_errchk
        retlw   0x01                    ; OK: drain end
p6dc_errchk:
        ; ERROR / +CME / +CMS prefixes -> drain end
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x04
        bc      p6dc_cme                ; v7 plan A: count < 5: try 4-char prefixes
        movlw   low str_error
        movwf   TBLPTRL, 0
        movlw   high str_error
        movwf   TBLPTRH, 0
        movlw   upper str_error
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6dc_end
p6dc_cme:
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x03
        bc      p6dc_other              ; v7 plan A: count < 4 skips compare
        movlw   low str_cme
        movwf   TBLPTRL, 0
        movlw   high str_cme
        movwf   TBLPTRH, 0
        movlw   upper str_cme
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6dc_end
        movlw   low str_cms
        movwf   TBLPTRL, 0
        movlw   high str_cms
        movwf   TBLPTRH, 0
        movlw   upper str_cms
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6dc_end
p6dc_other:
        retlw   0x00
p6dc_end:
        retlw   0x01
p6dc_body:
        bcf     PRODH, 7, 0             ; body consumed -> EXPECT_HEADER
        retlw   0x00

; ---------------------------------------------------------------------------
; p8_proto: protocol-body detection for the v8 normal-read
; classification. Entry BSR=2. Returns Z=1 if the body at 0x0200
; looks like a URC/protocol line or is CR/LF-only:
;   '+' initial (all +-URCs and +CMGL headers), "AT+"/"AT*",
;   RING / NO CARRIER / BUSY / NO ANSWER / CONNECT / ERROR,
;   OK exact, digit+comma header tail, CR/LF-only.
; Clobbers W/FSR0/PRODL/PRODH/TBLPTR. Body is NUL-terminated by
; function_046, so fixed-length prefix compares are safe.
; ---------------------------------------------------------------------------
p8_proto:
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x2B                    ; '+'
        bnz     p8p_scan0
        goto    p8p_hit
p8p_scan0:
        ; CR/LF-only scan (body[0..3])
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
p8p_scan:
        movf    POSTINC0, 0, 0
        movwf   PRODL, 0
        bnz     p8p_sc1
        goto    p8p_hit                 ; NUL: CR/LF only
p8p_sc1:
        xorlw   0x0D
        bz      p8p_scan
        movf    PRODL, 0, 0
        xorlw   0x0A
        bz      p8p_scan
        ; digit + comma header tail?
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x39
        bnc     p8p_at2                 ; > '9': not digit
        movf    INDF0, 0, 0
        sublw   0x2F
        bc      p8p_at2                 ; < '0': not digit
        movlw   0x01
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x2C                    ; ','
        bz      p8p_hit
p8p_at2:
        ; "AT+" / "AT*"
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x41                    ; 'A'
        bnz     p8p_words
        movf    POSTINC0, 0, 0
        sublw   0x54                    ; 'T'
        bnz     p8p_words
        movf    INDF0, 0, 0
        sublw   0x2B                    ; '+'
        bz      p8p_hit
        movf    INDF0, 0, 0
        sublw   0x2A                    ; '*'
        bz      p8p_hit
p8p_words:
        ; OK exact
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x4F                    ; 'O'
        bnz     p8p_ring
        movf    POSTINC0, 0, 0
        sublw   0x4B                    ; 'K'
        bnz     p8p_ring
        movf    INDF0, 0, 0
        sublw   0x0D
        bz      p8p_hit
        movf    INDF0, 0, 0
        iorlw   0x00
        bz      p8p_hit
p8p_ring:
        movlw   low str_ring
        movwf   TBLPTRL, 0
        movlw   high str_ring
        movwf   TBLPTRH, 0
        movlw   upper str_ring
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p8p_hit
        movlw   low str_nocarrier
        movwf   TBLPTRL, 0
        movlw   high str_nocarrier
        movwf   TBLPTRH, 0
        movlw   upper str_nocarrier
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x0A
        call    p6_prefix
        bz      p8p_hit
        movlw   low str_busy
        movwf   TBLPTRL, 0
        movlw   high str_busy
        movwf   TBLPTRH, 0
        movlw   upper str_busy
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p8p_hit
        movlw   low str_noanswer
        movwf   TBLPTRL, 0
        movlw   high str_noanswer
        movwf   TBLPTRH, 0
        movlw   upper str_noanswer
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x09
        call    p6_prefix
        bz      p8p_hit
        movlw   low str_connect
        movwf   TBLPTRL, 0
        movlw   high str_connect
        movwf   TBLPTRH, 0
        movlw   upper str_connect
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x07
        call    p6_prefix
        bz      p8p_hit
        movlw   low str_error
        movwf   TBLPTRL, 0
        movlw   high str_error
        movwf   TBLPTRH, 0
        movlw   upper str_error
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p8p_hit
        iorlw   0x01                    ; Z=0: not protocol-like
        return
p8p_hit:
        iorlw   0x00                    ; Z=1 (W=0 on match paths)
        return

; ---------------------------------------------------------------------------
; p8_idxnum: numeric captured index -> PRODL (0xFE if capture
; invalid). Entry BSR=2. Clobbers W/PRODH.
; ---------------------------------------------------------------------------
p8_idxnum:
        movf    PIDXLEN, 0, 1
        sublw   0x01
        bz      p8i_ok
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      p8i_ok
        movlw   0xFE
        movwf   PRODL, 0
        return
p8i_ok:
        movf    PIDX0, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     p8i_out
        movf    PRODL, 0, 0
        mullw   0x0A
        movf    PIDX1, 0, 1
        andlw   0x0F
        addwf   PRODL, 1, 0
p8i_out:
        return

; ---------------------------------------------------------------------------
; p8_fp_store: store current fingerprint (index in PRODL on entry
; via p8_idxnum, length 0x2BB, body[0..2]) and set normal-seen.
; Entry BSR=2. Clobbers W/FSR0.
; ---------------------------------------------------------------------------
p8_fp_store:
        movf    PRODL, 0, 0
        movwf   PSTRIKE, 1
        movf    P2BB, 0, 1
        movwf   FP_LEN, 1
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        movwf   FP_B0, 1
        movf    POSTINC0, 0, 0
        movwf   FP_B1, 1
        movf    INDF0, 0, 0
        movwf   FP_B2, 1
        bsf     FP_STATE, 4, 1          ; normal seen
        return

; ---------------------------------------------------------------------------
; p8_fp_match: Z=1 if current read matches the stored fingerprint
; (index in PRODL on entry) and normal-seen is set. Entry BSR=2.
; Clobbers W/FSR0.
; ---------------------------------------------------------------------------
p8_fp_match:
        btfss   FP_STATE, 4, 1
        bra     p8m_no
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0
        bnz     p8m_no
        movf    FP_LEN, 0, 1
        subwf   P2BB, 0, 1
        bnz     p8m_no
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        subwf   FP_B0, 0, 1
        bnz     p8m_no
        movf    POSTINC0, 0, 0
        subwf   FP_B1, 0, 1
        bnz     p8m_no
        movf    INDF0, 0, 0
        subwf   FP_B2, 0, 1
        bnz     p8m_no
        iorlw   0x00                    ; Z=1
        return
p8m_no:
        iorlw   0x01                    ; Z=0
        return

; ---------------------------------------------------------------------------
; patch6_055_wrap: hook H5 at 0x028B2. v8 judgment per activation:
;  - reply sent & deleted (bit1): clear fingerprint state, next.
;  - normal read (bit5), no reply: fingerprint match -> strict
;    delete (two identical normal reads); else store fingerprint
;    and re-read next activation.
;  - abnormal read (bit4) or 045 result 4: count per index;
;    re-read up to 4 per firing; 8 abnormal reads in total ->
;    strict delete (poison purge; invalid index -> give up
;    without refire). Per-firing cap hit -> refire (bit7).
;  - nothing consumed: +CMTI counted (bit2) -> next; alignment
;    retries (F003 + relist) up to 3; then phase end: UNREAD ->
;    REC READ phase (M1), READ -> end (045 result 5 -> refire).
; Activation cap 24 per firing (cap hit with pending state ->
; refire). The consumer tail (patch8_ctail) honors bit7.
; ---------------------------------------------------------------------------
patch6_055_wrap:
        movlb   0x02
        clrf    PDCNT, 1
        bcf     PFLAGS, 7, 1            ; refire = 0
        bcf     PFLAGS, 0, 1            ; phase = UNREAD
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   ABN_SNAP, 1             ; abnormal total snapshot
        movf    FP_STATE, 0, 1
        andlw   0x9F                    ; alignment retries = 0
        movwf   FP_STATE, 1             ; (FP_STATE bits5-6)
p8wrap_loop:
        movlb   0x02
        bcf     PFLAGS, 1, 1            ; per-activation reply reset
        call    F055, 0
        movlb   0x02
        btfsc   PFLAGS, 1, 1
        bra     p8wrap_sent
        btfsc   PFLAGS, 5, 1
        bra     p8wrap_normal
        btfsc   PFLAGS, 4, 1
        bra     p8wrap_abn
        ; 045-only outcomes (046 did not run): P046RES = 045 result
        movf    P046RES, 0, 1
        sublw   0x04
        bz      p8wrap_abn              ; sender >11: abnormal bucket
        sublw   0x05
        bz      p8wrap_align            ; budget out: alignment retry
        ; result 1 (or other): phase end, unless +CMTI counted
        btfsc   PFLAGS, 2, 1
        bra     p8wrap_next
        bra     p8wrap_phase
p8wrap_sent:
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        bra     p8wrap_next
p8wrap_normal:
        movlb   0x02
        call    p8_idxnum               ; PRODL = index
        call    p8_fp_match
        bnz     p8wrap_store
        call    PCM_STRICT              ; two identical normal reads
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        bra     p8wrap_next
p8wrap_store:
        movlb   0x02
        call    p8_idxnum
        call    p8_fp_store
        movf    FP_STATE, 0, 1
        andlw   0x10                    ; normal read resets abnormal
        movwf   FP_STATE, 1             ; total (keep normal-seen)
        clrf    ABN_SNAP, 1
        bra     p8wrap_next
p8wrap_abn:
        movlb   0x02
        call    p8_idxnum               ; PRODL = index (0xFE invalid)
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0
        bz      p8wrap_abn2
        movf    PRODL, 0, 0             ; new index bucket
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
p8wrap_abn2:
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        incf    PRODL, 1, 0             ; total++
        movf    FP_STATE, 0, 1
        andlw   0xF0                    ; keep seen/retries bits
        iorwf   PRODL, 0, 0
        movwf   FP_STATE, 1
        movf    FP_STATE, 0, 1
        andlw   0x0F
        sublw   0x08
        bnc     p8wrap_purge             ; total >= 8: purge bound
        movf    FP_STATE, 0, 1
        andlw   0x0F
        subwf   ABN_SNAP, 0, 1          ; per-firing = total - snap
        sublw   0x04
        bnc     p8wrap_refire            ; per-firing >= 4
        bra     p8wrap_next
p8wrap_purge:
        movlb   0x02
        movf    PSTRIKE, 0, 1
        sublw   0xFE
        bz      p8wrap_giveup           ; invalid index: cannot delete
        call    PCM_STRICT
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        bra     p8wrap_next
p8wrap_giveup:
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        bra     p8wrap_phase            ; no refire: wait for +CMTI
p8wrap_refire:
        bsf     PFLAGS, 7, 1
        bra     p8wrap_phase
p8wrap_align:
        btfsc   PFLAGS, 2, 1
        bra     p8wrap_next
        movf    FP_STATE, 0, 1
        andlw   0x60
        sublw   0x60
        bz      p8wrap_alignend         ; retries == 3
        movlw   0x20
        addwf   FP_STATE, 1, 1          ; retries++
        movlb   0x02
        call    F003, 0
        bra     p8wrap_loop
p8wrap_alignend:
        bsf     PFLAGS, 7, 1            ; refire after phase sweep
        bra     p8wrap_phase
p8wrap_phase:
        movlb   0x02
        btfsc   PFLAGS, 0, 1
        bra     p8wrap_done              ; READ phase done
        bsf     PFLAGS, 0, 1            ; -> REC READ phase (M1)
        movf    FP_STATE, 0, 1
        andlw   0x9F                    ; alignment retries reset
        movwf   FP_STATE, 1
        bra     p8wrap_next
p8wrap_next:
        movlb   0x02
        incf    PDCNT, 1, 1
        movf    PDCNT, 0, 1
        sublw   0x18                    ; 24 activations
        bz      p8wrap_cap
        bra     p8wrap_loop
p8wrap_cap:
        ; cap hit: refire if state pending (fingerprint stored or
        ; abnormal count > 0 or UNREAD phase unfinished)
        btfss   PFLAGS, 0, 1
        bsf     PFLAGS, 7, 1
        movf    FP_STATE, 0, 1
        iorlw   0x00
        bz      p8wrap_done
        bsf     PFLAGS, 7, 1
p8wrap_done:
        movlb   0x02
        return

; ---------------------------------------------------------------------------
; patch8_ctail: hook at 0x28C6 (consumer tail; replaces clrf 0x2BA
; + bcf 0x8F,3). If the wrap requested a refire (PFLAGS bit7),
; keep 0x2BA nonzero and reload the display timer (1055 ticks,
; ~25 s) plus the +CMTI LED parameters, reserving the next
; firing; otherwise clear 0x2BA as stock. Shoulders bcf 0x8F,3.
; ---------------------------------------------------------------------------
patch8_ctail:
        movff   BSR, 0x02FE
        movlb   0x02
        btfss   PFLAGS, 7, 1
        bra     p8ct_clear
        bcf     PFLAGS, 7, 1
        movf    P2BA, 0, 1
        bnz     p8ct_timer
        incf    P2BA, 1, 1
p8ct_timer:
        movlw   0x1F
        movwf   0xD7, 1                 ; 0x2D7 = 1055 low
        movlw   0x04
        movwf   0xD8, 1                 ; 0x2D8 = 1055 high
        movlw   0x01
        movwf   0xDD, 1                 ; LED params as +CMTI handling
        movlw   0x03
        movwf   0xDE, 1
        movlw   0x1E
        movwf   0xDF, 1
        bra     p8ct_out
p8ct_clear:
        clrf    P2BA, 1
p8ct_out:
        bcf     0x8F, 3, 0              ; shoulder (SWDTE restore)
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch8_cmgd: hook H4 at 0x04FCE (function_056 CMGS-success tail).
; v8: delete the captured message only on a NORMAL read
; (PFLAGS bit5) with a valid index, and mark reply-sent (bit1)
; only then. No delete-all fallback: contexts without a normal
; read (boot "reboot completed" send) rely on the stock boot
; clear at 0x1CEA.
; ---------------------------------------------------------------------------
patch8_cmgd:
        movff   BSR, 0x02FE
        movlb   0x02
        btfss   PFLAGS, 5, 1
        bra     p8cm_out
        call    PCM_CHECK
        bnz     p8cm_out
        call    PCM_DELETE
        movlb   0x02
        bsf     PFLAGS, 1, 1
p8cm_out:
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch8_f056_fix: hook at 0x4FB2 (function_056 completion
; mismatch path; replaces call F012 + call F003 + bra collect).
; Shoulders F012 + F003, resets the collection index local[1]=0,
; and returns; the caller then branches to the '+' wait at
; 0x4EE2 (budget reloaded there), so a +CMTI arriving before
; +CMGS no longer wedges the collection buffer head.
; ---------------------------------------------------------------------------
patch8_f056_fix:
        movff   BSR, 0x02FE
        call    F012, 0
        movlb   0x02
        call    F003, 0
        movlw   0x01
        clrf    0xDB, 0                 ; PLUSW1[1] = collection index
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_boot_init: boot hook at 0x01D8C. Shoulders the v1 boot
; completion (reboot-completed send), then initializes v6 RAM.
; ---------------------------------------------------------------------------
patch6_boot_init:
        movff   BSR, 0x02FE
        call    PBOOT, 0
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    PFLAGS, 1
        clrf    P056STAT, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
        clrf    FP_LEN, 1
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_clvl_wrap: F-F. Hooks at 0x01C26 / 0x0340C / 0x039CC.
; Shoulders the CLVL getter; for a nonzero result, validates the
; collected line shape at 0x0323 (" <d>\r" or " <dd>\r") and
; clamps values >= 10 to 0 (rejected), so the report generator's
; SP>9 skip path is unreachable. BSR preserved; W = result.
; ---------------------------------------------------------------------------
patch6_clvl_wrap:
        movff   BSR, 0x02FE
        call    F_GETSP, 0
        movwf   PRODL, 0
        iorlw   0x00
        bz      p6c_out                 ; 0: return as-is
        movlb   0x03
        movf    0x25, 0, 1             ; [0x325]
        sublw   0x0D
        bz      p6c_out                 ; CR: 1-digit shape, accept
        movf    0x25, 0, 1
        sublw   0x39
        bnc     p6c_reject              ; > '9'
        movf    0x25, 0, 1
        sublw   0x2F
        bc      p6c_reject              ; < '0'
        movf    0x26, 0, 1             ; [0x326]
        sublw   0x0D
        bnz     p6c_reject              ; not CR
        movf    PRODL, 0, 0
        sublw   0x09
        bnc     p6c_reject              ; value > 9: clamp to reject
        bra     p6c_out
p6c_reject:
        clrf    PRODL, 0
p6c_out:
        movf    PRODL, 0, 0
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_g1_esc: G1, hook H9 at 0x04EA0 (function_056 prompt-wait
; timeout). Sends ESC to abort the module's SMS-body input state,
; drains the response for 42 ticks, then shoulders function_012.
; ---------------------------------------------------------------------------
patch6_g1_esc:
        movff   BSR, 0x02FE
        movlb   0x02
        movlw   0x1B                    ; ESC
        movwf   POSTINC1, 0
        call    F_TX, 0
        movf    POSTDEC1, 1, 0
        movlw   0x2A                    ; 42 ticks
        movwf   P2DB, 1
p6g1_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      p6g1_done
        call    F002, 0
        bra     p6g1_rd
p6g1_done:
        call    F012, 0                 ; shoulder: error blink
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_cmgs_ok: G2' confirm hook H7 at 0x04FA8 (+CMGS match path
; only). Shoulders the OK wait, records send confirmation, and
; preserves W (used at 0x04FAC) and BSR.
; ---------------------------------------------------------------------------
patch6_cmgs_ok:
        movff   BSR, 0x02FE
        call    F004, 0
        movwf   PRODL, 0
        movlb   0x02
        movlw   0x01
        movwf   P056STAT, 1
        movf    PRODL, 0, 0
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch6_reboot_send: G2'. Hooks H8 at 0x6078 and H8b at 0x6156
; (the reboot patch's two function_056 calls). Clears P056STAT,
; shoulders function_056, and if the send is unconfirmed waits up
; to 3 rounds x 255 ticks for +CMGS / ERROR-class line heads.
; +CMTI lines met while waiting are counted into 0x2BA.
; ---------------------------------------------------------------------------
patch6_reboot_send:
        movff   BSR, 0x02FE
        movlb   0x02
        clrf    P056STAT, 1
        call    F056, 0
        movlb   0x02
        movf    P056STAT, 0, 1
        bnz     p6rs_out                ; confirmed: no wait
        movlw   0x03
        movwf   PMIRROR, 1              ; rounds left
p6rs_round:
        movlw   0xFF
        movwf   P2DB, 1                 ; 255 ticks
        clrf    PRODH, 0                ; line char count
p6rs_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      p6rs_next
        call    F002, 0
        movwf   PRODL, 0
        iorlw   0x00
        bz      p6rs_rd
        sublw   0x0A
        bz      p6rs_eol
        movf    PRODH, 0, 0
        sublw   0x05
        bnc     p6rs_cnt                ; count >= 6: prefix store full
        movf    PRODH, 0, 0
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p6rs_cnt:
        movf    PRODH, 0, 0
        sublw   0x0F
        bz      p6rs_rd
        incf    PRODH, 1, 0
        bra     p6rs_rd
p6rs_eol:
        call    p6rs_classify           ; W=1: stop waiting
        iorlw   0x00
        bnz     p6rs_out
        clrf    PRODH, 0
        bra     p6rs_rd
p6rs_next:
        decfsz  PMIRROR, 1, 1
        bra     p6rs_round
p6rs_out:
        movff   0x02FE, BSR
        return

; p6rs_classify: W=1 if the line head confirms send outcome
; (+CMGS, or ERROR/+CMS/+CME failure), else W=0 (+CMTI counted).
p6rs_classify:
        movf    PRODH, 0, 0
        sublw   0x04
        bc      p6rc_short              ; v7 plan A: count < 5 skips 5-char compares
        movlw   low str_cmgs
        movwf   TBLPTRL, 0
        movlw   high str_cmgs
        movwf   TBLPTRH, 0
        movlw   upper str_cmgs
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6rc_stop
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6rc_err
        movlb   0x02
        incf    P2BA, 1, 1
        retlw   0x00
p6rc_err:
        movlw   low str_error
        movwf   TBLPTRL, 0
        movlw   high str_error
        movwf   TBLPTRH, 0
        movlw   upper str_error
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6rc_stop
p6rc_short:
        movf    PRODH, 0, 0
        sublw   0x03
        bc      p6rc_cont               ; v7 plan A: count < 4 skips compare
        movlw   low str_cme
        movwf   TBLPTRL, 0
        movlw   high str_cme
        movwf   TBLPTRH, 0
        movlw   upper str_cme
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6rc_stop
        movlw   low str_cms
        movwf   TBLPTRL, 0
        movlw   high str_cms
        movwf   TBLPTRH, 0
        movlw   upper str_cms
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6rc_stop
p6rc_cont:
        retlw   0x00
p6rc_stop:
        retlw   0x01

; ---------------------------------------------------------------------------
; patch6_g3: G3. Called from H10 at 0x1460 (function_029 software
; branch entry). If RA2=1 (module powered), load the original 633
; tick budget; if RA2=0, assert CM_PWR_ON (LATA3) and load the POR
; budget 1266. Returns BSR=2 for the wait loop at 0x146A.
; ---------------------------------------------------------------------------
patch6_g3:
        movlb   0x02
        btfsc   PORTA, 2, 0             ; RA2 = module power state
        bra     p6g3_633
        bsf     LATA, 3, 0              ; CM_PWR_ON
        movlw   0xF2
        movwf   0xD7, 1
        movlw   0x04
        movwf   0xD8, 1
        return
p6g3_633:
        movlw   0x79
        movwf   0xD7, 1
        movlw   0x02
        movwf   0xD8, 1
        return

; ---------------------------------------------------------------------------
str_cmgl:   db  "+CMGL"
str_cmti:   db  "+CMTI"
str_cmgs:   db  "+CMGS"
str_error:  db  "ERROR"
str_cme:    db  "+CME"
str_cms:    db  "+CMS"
str_ring:   db  "RING"
str_nocarrier: db "NO CARRIER"
str_busy:   db  "BUSY"
str_noanswer: db "NO ANSWER"
str_connect: db "CONNECT"
str_cmgl_read: db "AT+CMGL=\"REC READ\"\r", 0

; ===========================================================================
; DIAG PROBE (diagnostic firmware only; see diag-report.md)
;
; diag_f056: hook at 0x4E40 (function_056 entry; replaces the
; 4-byte movff FSR2L,POSTINC1, which is executed at dg_out).
; Only when the outgoing body is the settings report (starts
; "GAIN") does it run the probe; every other send is untouched.
; At that point normal v8 processing has already read the
; command and captured the sender, and the processed message is
; still stored (reply-time CMGD runs after CMGS success), so
; the probe cannot break the reply it annotates. Sequence:
;   CMGL REC UNREAD (U1) -> CMGL REC UNREAD again (U1b)
;   -> CMGL REC READ (R1) -> CMGR <processed index>
;   -> CMGL REC UNREAD (U2) -> CMGL REC READ (R2)
; then appends a short code string to the report body.
; The probe never deletes a stored message. It may mark stored
; messages read (that is what it measures); the processed one
; is deleted by the normal reply-time CMGD right after.
; Register discipline: BSR saved/restored via PBSR; BSR=2 for
; stock calls (F002/F003/F060/F061/F076), BSR=4 only for diag
; RAM; FSR0/TBLPTR/TABLAT/PRODH/PRODL/W clobbered (scratch at
; F056 entry, as in patch8_scan); FSR1 stack balanced.
; ===========================================================================
diag_f056:
        movff   BSR, 0x02FE
        movlb   0x02
        ; body starts "GAIN"? (settings report first segment)
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x47                    ; 'G'
        bnz     dg_out
        movf    POSTINC0, 0, 0
        sublw   0x41                    ; 'A'
        bnz     dg_out
        movf    POSTINC0, 0, 0
        sublw   0x49                    ; 'I'
        bnz     dg_out
        movf    POSTINC0, 0, 0
        sublw   0x4E                    ; 'N'
        bnz     dg_out
        ; normal sender length + processed index (numeric)
        movlb   0x04
        movlb   0x02
        movf    P2BC, 0, 1
        movlb   0x04
        movwf   D_NSLEN, 1
        movlw   0xFF
        movwf   D_PIDX, 1
        movlb   0x02
        movf    PIDXLEN, 0, 1
        bz      dg_probe
        sublw   0x02                    ; W = 2 - len
        bz      dg_pidx2                ; len 2
        bc      dg_pidx1                ; len 1
        bra     dg_probe                ; len >2 / 0xFF: unknown
dg_pidx2:
        movf    PIDX0, 0, 1             ; len 2
        addlw   0xD0                    ; -'0'
        mullw   0x0A
        movf    PRODL, 0, 0
        movlb   0x04
        movwf   D_PIDX, 1
        movlb   0x02
        movf    PIDX1, 0, 1
        addlw   0xD0
        movlb   0x04
        addwf   D_PIDX, 1, 1
        bra     dg_probe
dg_pidx1:
        movf    PIDX0, 0, 1
        addlw   0xD0
        movlb   0x04
        movwf   D_PIDX, 1
dg_probe:
        movlb   0x02
        call    F003                    ; ring clear (diag only)
        ; U1: REC UNREAD listing
        call    dg_cmd_unread
        call    dg_collect_list
        movlb   0x04
        movf    D_CNT, 0, 1
        movwf   D_U1, 1
        movf    D_FIDX, 0, 1
        movwf   D_U1I, 1
        movf    D_FSTAT, 0, 1
        movwf   D_U1S, 1
        ; U1b: REC UNREAD listing again (listing-mark test)
        movlb   0x02
        call    dg_cmd_unread
        call    dg_collect_list
        movlb   0x04
        movf    D_CNT, 0, 1
        movwf   D_U1B, 1
        ; R1: REC READ listing
        movlb   0x02
        call    dg_cmd_read
        call    dg_collect_list
        movlb   0x04
        movf    D_CNT, 0, 1
        movwf   D_R1, 1
        movf    D_FIDX, 0, 1
        movwf   D_R1I, 1
        movf    D_FSTAT, 0, 1
        movwf   D_R1S, 1
        ; target index: processed, else U1 first, else R1 first
        movf    D_PIDX, 0, 1
        movwf   D_TGT, 1
        sublw   0xFF
        bnz     dg_cmgr
        movf    D_U1, 0, 1
        bz      dg_tgt_r
        movf    D_U1I, 0, 1
        movwf   D_TGT, 1
        bra     dg_cmgr
dg_tgt_r:
        movf    D_R1, 0, 1
        bz      dg_no_tgt
        movf    D_R1I, 0, 1
        movwf   D_TGT, 1
        bra     dg_cmgr
dg_no_tgt:
        movlw   0x2D                    ; '-': no CMGR target
        movwf   D_CLS, 1
        movwf   D_TERM, 1
        movlw   0xFF
        movwf   D_SLEN, 1
        call    dg_fill_dots
        bra     dg_after
dg_cmgr:
        movlb   0x02
        call    dg_cmd_cmgr
        call    dg_collect_cmgr
dg_after:
        ; U2 / R2: listings after CMGR
        movlb   0x02
        call    dg_cmd_unread
        call    dg_collect_list
        movlb   0x04
        movf    D_CNT, 0, 1
        movwf   D_U2, 1
        movlb   0x02
        call    dg_cmd_read
        call    dg_collect_list
        movlb   0x04
        movf    D_CNT, 0, 1
        movwf   D_R2, 1
        call    dg_append
dg_out:
        movff   FSR2L, POSTINC1         ; replaced F056 entry instr
        movff   0x02FE, BSR
        return

; dg_fill_dots: HDR/BOD = "......" (entry/exit BSR=4)
dg_fill_dots:
        movlw   0x20
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movlw   0x0C
        movwf   D_TMP, 1
dg_fd_loop:
        movlw   0x2E                    ; '.'
        movwf   POSTINC0, 0
        decfsz  D_TMP, 1, 1
        bra     dg_fd_loop
        return

; --- command senders (entry/exit BSR=2) ---
dg_cmd_unread:
        movlw   low str_d_unread
        movwf   POSTINC1, 0
        movlw   high str_d_unread
        movwf   POSTINC1, 0
        call    F060, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        return
dg_cmd_read:
        movlw   low str_d_read
        movwf   POSTINC1, 0
        movlw   high str_d_read
        movwf   POSTINC1, 0
        call    F060, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        return
; dg_cmd_cmgr: build AT+CMGR=<D_TGT> at 0x0323 (F076+F061,
; same layout as v9/v10 p9_send_cmgr), send without draining.
dg_cmd_cmgr:
        movlw   low str_d_cmgr
        movwf   0x00, 0
        movlw   high str_d_cmgr
        movwf   0x01, 0
        movlw   upper str_d_cmgr
        movwf   0x02, 0
        movff   0x000, POSTINC1
        movff   0x001, POSTINC1
        movff   0x002, POSTINC1
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F076, 0
        movlw   0x05
        subwf   FSR1L, 1, 0
        ; digits of D_TGT at 0x032B
        movlw   0x2B
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlb   0x04
        movf    D_TGT, 0, 1
        movwf   D_TMP, 1                ; value
        clrf    D_TMP2, 1               ; tens
dg_cc_tens:
        movf    D_TMP, 0, 1
        sublw   0x09
        bc      dg_cc_ones              ; value < 10
        movlw   0x0A
        subwf   D_TMP, 1, 1
        incf    D_TMP2, 1, 1
        bra     dg_cc_tens
dg_cc_ones:
        movf    D_TMP2, 0, 1
        bz      dg_cc_one
        addlw   0x30
        movwf   POSTINC0, 0
dg_cc_one:
        movf    D_TMP, 0, 1
        addlw   0x30
        movwf   POSTINC0, 0
        movlw   0x0D
        movwf   POSTINC0, 0
        clrf    INDF0, 0
        movlb   0x02
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F061, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        return

; --- response collectors ---
; dg_collect_list / dg_collect_cmgr: entry/exit BSR=2 (diag RAM
; accessed under BSR=4 inside). Reads lines from the UART ring
; (first 80 chars stored at 0x0323) until OK / ERROR-family /
; timeout / 32 lines. Budget 0x2DB: 255 ticks, +100 per line.
dg_collect_list:
        movlb   0x04
        clrf    D_MODE, 1
        bra     dg_collect
dg_collect_cmgr:
        movlb   0x04
        movlw   0x01
        movwf   D_MODE, 1
dg_collect:
        clrf    D_CNT, 1
        movlw   0xFF
        movwf   D_FIDX, 1
        movlw   0x2D                    ; '-'
        movwf   D_FSTAT, 1
        clrf    D_LINES, 1
        clrf    D_STAGE, 1
        movf    D_MODE, 0, 1
        bz      dg_col_go
        movlw   0x3F                    ; '?' until classified
        movwf   D_CLS, 1
        movwf   D_TERM, 1
        movlw   0xFF
        movwf   D_SLEN, 1
        call    dg_fill_dots
dg_col_go:
        movlb   0x02
        movlw   0xFF
        movwf   P2DB, 1
dg_col_line:
        call    dg_readline             ; W: 0 line, 2 timeout
        movlb   0x04
        movwf   D_TMP, 1
        movf    D_TMP, 0, 1
        bnz     dg_col_timeout
        incf    D_LINES, 1, 1
        call    dg_classify             ; W: 0 continue, 1 done
        movlb   0x04
        movwf   D_TMP, 1
        movf    D_TMP, 0, 1
        bnz     dg_col_done
        movf    D_LINES, 0, 1
        sublw   0x20                    ; 32 lines cap
        bz      dg_col_timeout
        movlb   0x02
        movlw   0x64                    ; +100 ticks per line
        movwf   P2DB, 1
        bra     dg_col_line
dg_col_timeout:
        movlb   0x04
        movf    D_MODE, 0, 1
        bz      dg_col_done
        movlw   0x54                    ; 'T'
        movwf   D_TERM, 1
        movf    D_CLS, 0, 1
        sublw   0x3F
        bnz     dg_col_done
        movlw   0x54
        movwf   D_CLS, 1
dg_col_done:
        movlb   0x02
        return

; dg_readline: entry/exit BSR=2. Stores line (<=80 chars) at
; 0x0323, length in D_LLEN. W=0 on LF, W=2 on budget out.
dg_readline:
        movlb   0x04
        clrf    D_LLEN, 1
        movlb   0x02
dg_rl_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      dg_rl_to
        call    F002
        iorlw   0x00
        bz      dg_rl_rd
        movwf   PRODL, 0
        sublw   0x0A                    ; LF?
        bz      dg_rl_ok
        movlb   0x04
        movf    D_LLEN, 0, 1
        sublw   0x4F
        bnc     dg_rl_cnt               ; len >= 80: no store
        movf    D_LLEN, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
dg_rl_cnt:
        movf    D_LLEN, 0, 1
        sublw   0xFF
        bz      dg_rl_next
        incf    D_LLEN, 1, 1
dg_rl_next:
        movlb   0x02
        bra     dg_rl_rd
dg_rl_ok:
        movlb   0x02
        retlw   0x00
dg_rl_to:
        retlw   0x02

; dg_classify: entry BSR=4, exit BSR=4. W=0 continue, W=1 done.
; Line at 0x0323, length D_LLEN.
dg_classify:
        ; empty line (len 0, or len 1 = CR)?
        movf    D_LLEN, 0, 1
        bz      dg_cl_cont
        sublw   0x01
        bnz     dg_cl_nonempty
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bz      dg_cl_cont
dg_cl_nonempty:
        ; OK exact?
        call    dg_is_ok
        movlb   0x04
        iorlw   0x00
        bz      dg_cl_ok
        ; ERROR / +CME / +CMS ?
        call    dg_err_class            ; W: 0 none, else class char
        movlb   0x04
        iorlw   0x00
        bz      dg_cl_noterr
        movwf   D_TMP, 1
        movf    D_MODE, 0, 1
        bz      dg_cl_done1             ; list: just finish
        movlw   0x45                    ; 'E' terminator
        movwf   D_TERM, 1
        movf    D_STAGE, 0, 1
        bnz     dg_cl_done1
        movf    D_TMP, 0, 1            ; stage 0: class = E/C/M
        movwf   D_CLS, 1
        call    dg_cap_hdr
        bra     dg_cl_done1
dg_cl_ok:
        movf    D_MODE, 0, 1
        bz      dg_cl_done1
        movlw   0x4F                    ; 'O' terminator
        movwf   D_TERM, 1
        movf    D_STAGE, 0, 1
        bnz     dg_cl_done1
        movlw   0x4F                    ; OK only: vanished index
        movwf   D_CLS, 1
        bra     dg_cl_done1
dg_cl_noterr:
        ; +CMTI: ignore in both modes
        call    dg_is_cmti
        movlb   0x04
        iorlw   0x00
        bz      dg_cl_cont
        movf    D_MODE, 0, 1
        bz      dg_cl_list
        bra     dg_cl_cmgr
dg_cl_list:
        call    dg_is_cmgl
        movlb   0x04
        iorlw   0x00
        bnz     dg_cl_cont              ; body/other line: ignore
        incf    D_CNT, 1, 1
        movf    D_CNT, 0, 1
        sublw   0x01
        bnz     dg_cl_cont              ; only first header parsed
        call    dg_parse_idx            ; D_FIDX, D_FSTAT
        bra     dg_cl_cont
dg_cl_cmgr:
        movf    D_STAGE, 0, 1
        bz      dg_cl_c0
        sublw   0x01
        bz      dg_cl_c1
        bra     dg_cl_cont              ; stage 2: wait for OK
dg_cl_c0:
        call    dg_is_cmgr_hdr
        movlb   0x04
        iorlw   0x00
        bnz     dg_cl_c0x
        movlw   0x48                    ; 'H' normal header
        movwf   D_CLS, 1
        call    dg_cap_hdr
        call    dg_parse_slen           ; D_SLEN
        movlb   0x04
        movlw   0x01
        movwf   D_STAGE, 1
        bra     dg_cl_cont
dg_cl_c0x:
        movf    D_CLS, 0, 1
        sublw   0x3F
        bnz     dg_cl_cont              ; keep first unknown line
        movlw   0x58                    ; 'X' unknown first line
        movwf   D_CLS, 1
        call    dg_cap_hdr
        bra     dg_cl_cont
dg_cl_c1:
        call    dg_cap_bod
        movlb   0x04
        movlw   0x02
        movwf   D_STAGE, 1
dg_cl_cont:
        movlb   0x04
        retlw   0x00
dg_cl_done1:
        movlb   0x04
        retlw   0x01

; --- line predicates (entry BSR=4, exit BSR=4, W=0 match) ---
; dg_line_char: W = offset -> W = char at 0x0323+offset
; (caller checked offset < stored length). Clobbers FSR0.
dg_line_char:
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        return
dg_is_ok:
        movf    D_LLEN, 0, 1
        sublw   0x02
        bz      dg_ok_chk
        movf    D_LLEN, 0, 1
        sublw   0x03
        bnz     dg_no
        movlw   0x02
        call    dg_line_char
        sublw   0x0D
        bnz     dg_no
dg_ok_chk:
        movlw   0x00
        call    dg_line_char
        sublw   0x4F                    ; 'O'
        bnz     dg_no
        movlw   0x01
        call    dg_line_char
        sublw   0x4B                    ; 'K'
        bnz     dg_no
        retlw   0x00
dg_no:
        retlw   0x01
; dg_err_class: W = 'E' ERROR, 'M' +CME, 'C' +CMS, 0 none
dg_err_class:
        movf    D_LLEN, 0, 1
        sublw   0x04
        bc      dg_ec_cme               ; len < 5: try +CMx
        movlw   low str_error
        movwf   TBLPTRL, 0
        movlw   high str_error
        movwf   TBLPTRH, 0
        movlw   upper str_error
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        movlb   0x04
        iorlw   0x00
        bnz     dg_ec_cme
        retlw   0x45                    ; 'E'
dg_ec_cme:
        movf    D_LLEN, 0, 1
        sublw   0x03
        bc      dg_ec_none               ; len < 4
        movlw   low str_cme
        movwf   TBLPTRL, 0
        movlw   high str_cme
        movwf   TBLPTRH, 0
        movlw   upper str_cme
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        movlb   0x04
        iorlw   0x00
        bnz     dg_ec_cms
        retlw   0x4D                    ; 'M'
dg_ec_cms:
        movlw   low str_cms
        movwf   TBLPTRL, 0
        movlw   high str_cms
        movwf   TBLPTRH, 0
        movlw   upper str_cms
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        movlb   0x04
        iorlw   0x00
        bnz     dg_ec_none
        retlw   0x43                    ; 'C'
dg_ec_none:
        retlw   0x00
dg_is_cmti:
        movf    D_LLEN, 0, 1
        sublw   0x04
        bc      dg_no                   ; len < 5
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        movlb   0x04
        return                          ; W from p6_prefix (Z=match)
dg_is_cmgl:
        movf    D_LLEN, 0, 1
        sublw   0x04
        bc      dg_no
        movlw   low str_cmgl
        movwf   TBLPTRL, 0
        movlw   high str_cmgl
        movwf   TBLPTRH, 0
        movlw   upper str_cmgl
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        movlb   0x04
        return
; dg_is_cmgr_hdr: "+CMGR" or "+CSGR" prefix, W=0 match
dg_is_cmgr_hdr:
        movf    D_LLEN, 0, 1
        sublw   0x04
        bc      dg_no
        movlw   0x00
        call    dg_line_char
        sublw   0x2B                    ; '+'
        bnz     dg_no
        movlw   0x01
        call    dg_line_char
        sublw   0x43                    ; 'C'
        bnz     dg_no
        movlw   0x02
        call    dg_line_char
        movwf   D_TMP, 1
        sublw   0x4D                    ; 'M'
        bz      dg_ch_gr
        movf    D_TMP, 0, 1
        sublw   0x53                    ; 'S'
        bnz     dg_no
dg_ch_gr:
        movlw   0x03
        call    dg_line_char
        sublw   0x47                    ; 'G'
        bnz     dg_no
        movlw   0x04
        call    dg_line_char
        sublw   0x52                    ; 'R'
        bnz     dg_no
        retlw   0x00

; dg_parse_idx: first +CMGL header -> D_FIDX (digits before the
; first quote), D_FSTAT (char 5 after first quote: 'U' unread,
; 'R' read, 'S' stored; '?' if unavailable). Entry/exit BSR=4.
dg_parse_idx:
        clrf    D_FIDX, 1
        movlw   0x3F                    ; '?'
        movwf   D_FSTAT, 1
        clrf    D_TMP, 1                ; offset
        clrf    D_TMP2, 1               ; seen digit / quote flag
dg_pi_loop:
        movf    D_TMP, 0, 1
        subwf   D_LLEN, 0, 1            ; W = len - offset
        bz      dg_pi_done
        bnc     dg_pi_done
        movf    D_TMP, 0, 1
        sublw   0x4F
        bnc     dg_pi_done              ; offset >= 80: not stored
        movf    D_TMP, 0, 1
        call    dg_line_char
        movwf   PRODL, 0
        sublw   0x22                    ; '"'?
        bz      dg_pi_quote
        movf    D_TMP2, 0, 1
        bnz     dg_pi_next              ; after quote: done below
        movf    PRODL, 0, 0
        sublw   0x39
        bnc     dg_pi_next              ; > '9'
        movf    PRODL, 0, 0
        sublw   0x2F
        bc      dg_pi_next              ; < '0'
        movf    PRODL, 0, 0             ; save char (mullw eats PRODL)
        movwf   D_QCNT, 1
        movf    D_FIDX, 0, 1            ; FIDX = FIDX*10 + digit
        mullw   0x0A
        movf    D_QCNT, 0, 1
        addlw   0xD0                    ; digit value
        addwf   PRODL, 0, 0             ; W = FIDX*10 + digit
        movwf   D_FIDX, 1
        bra     dg_pi_next
dg_pi_quote:
        movlw   0x01
        movwf   D_TMP2, 1
        movf    D_TMP, 0, 1             ; stat char at quote+5
        addlw   0x05
        movwf   D_TMP, 1
        movf    D_TMP, 0, 1
        subwf   D_LLEN, 0, 1
        bz      dg_pi_done
        bnc     dg_pi_done
        movf    D_TMP, 0, 1
        sublw   0x4F
        bnc     dg_pi_done
        movf    D_TMP, 0, 1
        call    dg_line_char
        movwf   D_FSTAT, 1
        bra     dg_pi_done
dg_pi_next:
        incf    D_TMP, 1, 1
        bra     dg_pi_loop
dg_pi_done:
        movlb   0x04
        return

; dg_parse_slen: CMGR header sender digits (between quote 3 and
; 4) -> D_SLEN; 0xFE if fewer than 4 quotes. Entry/exit BSR=4.
dg_parse_slen:
        clrf    D_SLEN, 1
        clrf    D_QCNT, 1
        clrf    D_TMP, 1                ; offset
dg_ps_loop:
        movf    D_TMP, 0, 1
        subwf   D_LLEN, 0, 1
        bz      dg_ps_end
        bnc     dg_ps_end
        movf    D_TMP, 0, 1
        sublw   0x4F
        bnc     dg_ps_end
        movf    D_TMP, 0, 1
        call    dg_line_char
        movwf   PRODL, 0
        sublw   0x22
        bnz     dg_ps_dig
        incf    D_QCNT, 1, 1
        movf    D_QCNT, 0, 1
        sublw   0x04
        bz      dg_ps_done              ; quote 4: complete
        bra     dg_ps_next
dg_ps_dig:
        movf    D_QCNT, 0, 1
        sublw   0x03
        bnz     dg_ps_next              ; only quote==3 field
        movf    PRODL, 0, 0
        sublw   0x39
        bnc     dg_ps_next
        movf    PRODL, 0, 0
        sublw   0x2F
        bc      dg_ps_next
        incf    D_SLEN, 1, 1
dg_ps_next:
        incf    D_TMP, 1, 1
        bra     dg_ps_loop
dg_ps_end:
        movlw   0xFE                    ; malformed header marker
        movwf   D_SLEN, 1
dg_ps_done:
        movlb   0x04
        return

; dg_cap_hdr / dg_cap_bod: copy first 6 line chars (sanitized
; to printable, else '.') into D_HDR / D_BOD. Entry/exit BSR=4.
dg_cap_hdr:
        movlw   0x20
        bra     dg_cap
dg_cap_bod:
        movlw   0x26
dg_cap:
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        clrf    D_TMP, 1                ; offset
dg_cap_loop:
        movf    D_TMP, 0, 1
        sublw   0x06
        bz      dg_cap_done
        movf    D_TMP, 0, 1
        subwf   D_LLEN, 0, 1            ; W = len - offset
        bz      dg_cap_dot
        bnc     dg_cap_dot
        movf    D_TMP, 0, 1
        sublw   0x4F
        bnc     dg_cap_dot
        ; char = line[offset], via guard of dest pointer
        movff   FSR0L, POSTINC1
        movff   FSR0H, POSTINC1
        movf    D_TMP, 0, 1
        call    dg_line_char
        movwf   PRODL, 0
        movff   PREDEC1, FSR0H
        movff   PREDEC1, FSR0L
        movf    PRODL, 0, 0
        sublw   0x7E
        bnc     dg_cap_dot              ; > '~'
        movf    PRODL, 0, 0
        sublw   0x1F
        bc      dg_cap_dot               ; < ' '
        movf    PRODL, 0, 0
        movwf   POSTINC0, 0
        bra     dg_cap_next
dg_cap_dot:
        movlw   0x2E                    ; '.'
        movwf   POSTINC0, 0
dg_cap_next:
        incf    D_TMP, 1, 1
        bra     dg_cap_loop
dg_cap_done:
        movlb   0x04
        return

; --- report body append (entry/exit BSR=4) ---
; Format: " DG U1=<cnt>/<idx><stat> U1b=<cnt> R1=<cnt>/<idx><stat>
; T=<tgt> C=<cls><term>:<hdr6>/<slen>/<bod6> U2=<cnt> R2=<cnt>
; S=<nslen> P=<pidx>"  (255 = none/unknown, 254 = malformed)
dg_append:
        ; find body NUL (cap 0x02A9, sender buffer at 0x02AA)
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
dg_ap_find:
        movf    INDF0, 0, 0
        bz      dg_ap_go
        incf    FSR0L, 1, 0
        movf    FSR0L, 0, 0
        sublw   0xA9
        bnz     dg_ap_find
dg_ap_go:
        movlw   low str_d_1
        movwf   TBLPTRL, 0
        movlw   high str_d_1
        movwf   TBLPTRH, 0
        movlw   upper str_d_1
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " DG U1="
        movf    D_U1, 0, 1
        call    dg_putnum
        movlw   0x2F                    ; '/'
        call    dg_putc
        movf    D_U1I, 0, 1
        call    dg_putnum
        movf    D_U1S, 0, 1
        call    dg_putc
        movlw   low str_d_2
        movwf   TBLPTRL, 0
        movlw   high str_d_2
        movwf   TBLPTRH, 0
        movlw   upper str_d_2
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " U1b="
        movf    D_U1B, 0, 1
        call    dg_putnum
        movlw   low str_d_3
        movwf   TBLPTRL, 0
        movlw   high str_d_3
        movwf   TBLPTRH, 0
        movlw   upper str_d_3
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " R1="
        movf    D_R1, 0, 1
        call    dg_putnum
        movlw   0x2F
        call    dg_putc
        movf    D_R1I, 0, 1
        call    dg_putnum
        movf    D_R1S, 0, 1
        call    dg_putc
        movlw   low str_d_4
        movwf   TBLPTRL, 0
        movlw   high str_d_4
        movwf   TBLPTRH, 0
        movlw   upper str_d_4
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " T="
        movf    D_TGT, 0, 1
        call    dg_putnum
        movlw   low str_d_5
        movwf   TBLPTRL, 0
        movlw   high str_d_5
        movwf   TBLPTRH, 0
        movlw   upper str_d_5
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " C="
        movf    D_CLS, 0, 1
        call    dg_putc
        movf    D_TERM, 0, 1
        call    dg_putc
        movlw   0x3A                    ; ':'
        call    dg_putc
        movlw   0x20                    ; D_HDR
        call    dg_put6
        movlw   0x2F
        call    dg_putc
        movf    D_SLEN, 0, 1
        call    dg_putnum
        movlw   0x2F
        call    dg_putc
        movlw   0x26                    ; D_BOD
        call    dg_put6
        movlw   low str_d_6
        movwf   TBLPTRL, 0
        movlw   high str_d_6
        movwf   TBLPTRH, 0
        movlw   upper str_d_6
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " U2="
        movf    D_U2, 0, 1
        call    dg_putnum
        movlw   low str_d_7
        movwf   TBLPTRL, 0
        movlw   high str_d_7
        movwf   TBLPTRH, 0
        movlw   upper str_d_7
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " R2="
        movf    D_R2, 0, 1
        call    dg_putnum
        movlw   low str_d_8
        movwf   TBLPTRL, 0
        movlw   high str_d_8
        movwf   TBLPTRH, 0
        movlw   upper str_d_8
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " S="
        movf    D_NSLEN, 0, 1
        call    dg_putnum
        movlw   low str_d_9
        movwf   TBLPTRL, 0
        movlw   high str_d_9
        movwf   TBLPTRH, 0
        movlw   upper str_d_9
        movwf   TBLPTRU, 0
        call    dg_putstr               ; " P="
        movf    D_PIDX, 0, 1
        call    dg_putnum
        clrf    INDF0, 0                ; NUL terminate
        return
; dg_putc: W = char, append at FSR0 (cap 0x02A9). BSR=4.
dg_putc:
        movwf   PRODL, 0
        movf    FSR0L, 0, 0
        sublw   0xA8
        bnc     dg_pc_done               ; FSR0L > 0xA8: full
        movf    PRODL, 0, 0
        movwf   POSTINC0, 0
dg_pc_done:
        return
; dg_putstr: ROM string at TBLPTR -> append. BSR=4.
dg_putstr:
        tblrd*+
        movf    TABLAT, 0, 0
        bz      dg_ps2_done
        call    dg_putc
        bra     dg_putstr
dg_ps2_done:
        return
; dg_put6: W = bank4 offset of 6 chars -> append. BSR=4.
; Uses FSR1 guard for the source pointer (FSR0 is dest).
dg_put6:
        movwf   D_TMP, 1
        movlw   0x06
        movwf   D_TMP2, 1
dg_p6_loop:
        movff   FSR0L, POSTINC1
        movff   FSR0H, POSTINC1
        movf    D_TMP, 0, 1
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODH, 0
        movff   PREDEC1, FSR0H
        movff   PREDEC1, FSR0L
        movf    PRODH, 0, 0
        call    dg_putc
        incf    D_TMP, 1, 1
        decfsz  D_TMP2, 1, 1
        bra     dg_p6_loop
        return
; dg_putnum: W = value 0-255 -> decimal append. BSR=4.
dg_putnum:
        movwf   D_TMP, 1
        clrf    D_TMP2, 1               ; hundreds
dg_pn_h:
        movf    D_TMP, 0, 1
        sublw   0x63
        bc      dg_pn_t                 ; value < 100
        movlw   0x64
        subwf   D_TMP, 1, 1
        incf    D_TMP2, 1, 1
        bra     dg_pn_h
dg_pn_t:
        movf    D_TMP2, 0, 1
        bz      dg_pn_t2
        addlw   0x30
        call    dg_putc
        movlw   0x01
        movwf   D_TMP2, 1               ; printed flag
        bra     dg_pn_t3
dg_pn_t2:
        clrf    D_TMP2, 1
dg_pn_t3:
        clrf    PRODH, 0                ; tens
dg_pn_tl:
        movf    D_TMP, 0, 1
        sublw   0x09
        bc      dg_pn_ones
        movlw   0x0A
        subwf   D_TMP, 1, 1
        incf    PRODH, 1, 0
        bra     dg_pn_tl
dg_pn_ones:
        movf    PRODH, 0, 0
        bnz     dg_pn_pt
        movf    D_TMP2, 0, 1
        bz      dg_pn_po
dg_pn_pt:
        movf    PRODH, 0, 0
        addlw   0x30
        call    dg_putc
dg_pn_po:
        movf    D_TMP, 0, 1
        addlw   0x30
        call    dg_putc
        return

str_d_unread: db "AT+CMGL=\"REC UNREAD\"\r", 0
str_d_read:   db "AT+CMGL=\"REC READ\"\r", 0
str_d_cmgr:   db "AT+CMGR=", 0
str_d_1: db " DG U1=", 0
str_d_2: db " U1b=", 0
str_d_3: db " R1=", 0
str_d_4: db " T=", 0
str_d_5: db " C=", 0
str_d_6: db " U2=", 0
str_d_7: db " R2=", 0
str_d_8: db " S=", 0
str_d_9: db " P=", 0

        end
