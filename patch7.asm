; TaxiCall G3 v7 patch (PIC18F8722, MPLAB C18 firmware)
; v6 (stream-residue countermeasures + reboot-loop guards) plus the
; fixes for the v6 real-device NGs (3rd queued SMS lost, queued
; reboot not executed, rdmem after a >160-char body lost; see
; v6-ng-trace.md and v6-discrimination-results.md). Layered on
; v1 (SMS reboot) + v2 (auto recovery) + v4 (SMS clear fix) +
; v5 (re-verification strengthening) + v6. Placed at 0x64B0,
; replacing the v6 patch6 block in place. v7 changes are marked
; "v7" in comments; everything else is byte-identical logic to
; patch6.asm. See v7-report.md.
;
; v7 changes (v6-ng-trace.md section 4, plans A-E):
;  A   Drain / G2' prefix-match guards were inverted (bnc where bc
;      belongs): real-length lines never compared, so EXPECT_BODY
;      and drain-time +CMTI counting were dead. Fixed at 7 sites.
;  B   046 result 2 with a CR/LF-only body (phase-shift suspect)
;      is quarantined and re-read once instead of being silently
;      deleted. Genuine 1-char bodies still delete immediately.
;  C2  Wrap retries F055 once per firing (after F003 ring clear)
;      when an activation ends with nothing consumed, covering
;      the function_045 buffer-trap alignment failure.
;  D   patch6_045_pre preserves PFLAGS bit1 (reply sent) and bit7
;      (retry used) across its clear, so an internal second pass
;      of F055 cannot lose the "already replied" fact; the wrap
;      resets bit1 per activation.
;  E   046 result 4 (overlong body) is quarantined for one re-read
;      before deletion, and the drain starts in EXPECT_BODY so
;      the residual body line cannot end the drain early.
;
; Contents:
;  F-A'  CMGL complete-read drain after function_046 (patch6_046_wrap
;        + p6_drain): consume the rest of the CMGL response (2nd+
;        entries, terminating OK) before the parser / report
;        generator runs, so residue lines can no longer contaminate
;        later transactions. +CMTI lines met during the drain are
;        counted into 0x2BA exactly like the URC classifier does.
;  F-E   Strict deletion + quarantine: a message is deleted only if
;        its body was actually consumed (046 result in {0,2,4} and a
;        valid captured index). A body that looks like a protocol
;        line (+CMGL/+CMTI/OK/ERROR/+CME/+CMS) is quarantined once
;        (body[0] := LF so the walk ends silently, index recorded in
;        PSTRIKE_IDX) and re-read on the next wrap iteration with a
;        cleaned stream; a second sighting is treated as genuine.
;  F-F   CLVL getter wrapper: shape-check the collected response
;        line and clamp the return value to 0..9 so the report
;        generator's SP>9 skip path (0x39DC) is unreachable.
;  G1    ESC on function_056 prompt-wait timeout (H9): abort the
;        module's SMS-body input state before returning.
;  G2'   reboot send-completion wait: P056STAT is set by the +CMGS
;        match hook (H7); patch6_reboot_send waits up to ~18 s extra
;        (3 rounds x 255 ticks) for send confirmation before the
;        reboot patch proceeds to RESET / boot completion.
;  G3    function_029 software-reset branch: if RA2=0 (module
;        powered down), assert CM_PWR_ON (RA3) and use the POR
;        budget (1266 ticks), closing the D-path trap.
;
; Patch RAM: v4 RAM 0x2F8-0x2FF (PFLAGS bits extended, see below)
; plus three new bytes verified unreferenced in v5 (movff / banked /
; FSR-reachability scan, 2026-12-08):
;   P046RES    0x02B6  function_046 result code
;   PSTRIKE_IDX 0x02B7 quarantined index (numeric, 0xFF = none)
;   P056STAT   0x02D3  056 send-confirmed flag (1 = confirmed).
;     NOTE: the design's first choice 0x02EA (and fallback 0x02EB)
;     turned out to be ISR LED-pattern work bytes; 0x02D3 passed
;     the same 3-system scan (DTMF buffer writes cap at 0x02D2).
;
; PFLAGS (0x2FD) bits: 0=parser reached (compat, unused),
;   1=reply sent (056 deleted), 2=+CMTI seen during drain,
;   3=drain aborted, 4=quarantined this cycle,
;   5=046 result==0, 6=046 consumed a body line (result in {0,2,4}),
;   7=v7: wrap retry already used this firing (plan C2). In v6
;   bit7 was never set or read (verified by scanning every bit
;   operation on 0x2FD in the v6 image: bits 0-6 only), so v7
;   allocates it without changing any existing bit's meaning.
;   patch6_045_pre preserves bits 7 and 1 across its clear
;   (plan D); the wrap clears bit7 at entry and bit1 per
;   activation, so neither leaks across activations.
;
; BSR discipline: routines save BSR to PBSR via movff on entry and
; restore before returning, except patch6_055_wrap (its caller at
; 0x28B2 re-issues movlb 0x2 right after the call, as for 055) and
; patch6_g3 (returns BSR=2 by construction). Inner routines never
; nest inside each other except p6_* helpers called from the wraps
; (they keep BSR=2 and use ACCESS-bank SFRs only).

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

        org     0x64B0

; ---------------------------------------------------------------------------
; patch6_045_pre: hook H1 at 0x02C7E (function_045's CMGL send).
; Same initialization as v4's patch_045_pre (clears index capture),
; then shoulders the original call.
; v7 plan D: PFLAGS bits 7 (wrap retry used) and 1 (reply sent)
; are preserved across the clear instead of clearing wholesale.
; bit1 must survive F055's internal second pass (0x2BD==1 path):
; if pass 1 sent a reply (056 already deleted that message) and
; pass 2 re-enters 045, losing bit1 would make the wrap judge
; pass 2's message as if nothing had been sent. bit6 is NOT
; preserved: patch6_046_wrap re-derives it from each 046 call,
; and plan C2's retry covers the pass-2 046-failure residual.
; The wrap clears bit1 per activation and bit7 per firing, so
; preservation never leaks across activations.
; ---------------------------------------------------------------------------
patch6_045_pre:
        movff   BSR, 0x02FE
        movlb   0x02
        clrf    PIDX0, 1
        clrf    PIDX1, 1
        clrf    PIDX2, 1
        clrf    PIDXLEN, 1
        clrf    PMIRROR, 1
        movf    PFLAGS, 0, 1            ; v7 plan D: keep bit7+bit1
        andlw   0x82
        movwf   PFLAGS, 1
        movff   0x02FE, BSR
        call    F060, 0
        return

; ---------------------------------------------------------------------------
; patch6_046_wrap: hooks H3 at 0x048A0 (system B) and H3b at 0x0434C
; (system A). Shoulders function_046, records the result, runs the
; complete-read drain (F-A'), then the quarantine check (F-E).
; W (046 result) and BSR are preserved for the caller.
; ---------------------------------------------------------------------------
patch6_046_wrap:
        movff   BSR, 0x02FE
        call    F046, 0                 ; W = result
        movwf   PRODL, 0
        movlb   0x02
        movf    PRODL, 0, 0
        movwf   P046RES, 1
        iorlw   0x00
        bnz     p6w_not0
        bsf     PFLAGS, 0, 1            ; parser reached (compat)
        bsf     PFLAGS, 5, 1            ; result == 0
p6w_not0:
        movf    P046RES, 0, 1
        bz      p6w_cons
        sublw   0x02
        bz      p6w_cons
        movf    P046RES, 0, 1
        sublw   0x04
        bnz     p6w_drain
p6w_cons:
        bsf     PFLAGS, 6, 1            ; result in {0,2,4}: body consumed
p6w_drain:
        call    p6_drain                ; F-A' (BSR=2 in/out)
        movlb   0x02
        btfss   PFLAGS, 6, 1
        bra     p6w_out
        call    PCM_CHECK               ; Z=1: captured index valid
        bnz     p6w_out
        call    p6_quar                 ; F-E quarantine check
p6w_out:
        movlb   0x02
        movf    P046RES, 0, 1           ; W = 046 result restored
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
; p6_quar: F-E quarantine check. Entry: BSR=2, PFLAGS bit6 set,
; captured index valid (pcm_check passed). If the body at 0x0200
; looks like a protocol line and this index is not the struck one,
; quarantine it: body[0] := LF (walk ends silently), record the
; index in PSTRIKE, set PFLAGS bit4. If the index matches the
; strike, this is the clean re-read: clear the strike and let the
; body through. Clobbers W/FSR0/PRODL/PRODH/TBLPTR.
; ---------------------------------------------------------------------------
p6_quar:
        ; numeric index -> PRODL
        movf    PIDX0, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     p6q_idxdone
        movf    PRODL, 0, 0
        mullw   0x0A                    ; PRODL = d0*10 (PRODH=0)
        movf    PIDX1, 0, 1
        andlw   0x0F
        addwf   PRODL, 1, 0
p6q_idxdone:
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0             ; W = idx - strike
        bnz     p6q_check
        movlw   0xFF
        movwf   PSTRIKE, 1              ; re-read: clear strike, genuine
        return
p6q_check:
        ; v7 plan B: 046 result 2 whose body is CR/LF only means
        ; 046 grabbed an empty line instead of the real body
        ; (phase shift). Quarantine it for one re-read instead of
        ; silently deleting. A genuine short body (any non-CR/LF
        ; char, e.g. a 1-char SMS) falls through to the normal
        ; dispatch and is deleted as consumed, as in v6.
        ; Result 2 guarantees NUL within body[0..3].
        movf    P046RES, 0, 1
        sublw   0x02
        bnz     p6q_res4
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
p6q_scan:
        movf    POSTINC0, 0, 0
        movwf   PRODL, 0
        bz      p6q_hit                 ; NUL: CR/LF only -> quarantine
        xorlw   0x0D
        bz      p6q_scan                ; CR: keep scanning
        movf    PRODL, 0, 0
        xorlw   0x0A
        bz      p6q_scan                ; LF: keep scanning
        bra     p6q_dispatch            ; other char: genuine short body
p6q_res4:
        ; v7 plan E: 046 result 4 (overlong body) also gets one
        ; re-read before deletion, so a phase-shifted stream after
        ; a long body cannot silently drop the following message.
        ; The strike mechanism bounds this to a single re-read.
        movf    P046RES, 0, 1
        sublw   0x04
        bz      p6q_hit
p6q_dispatch:
        ; body[0] dispatch
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x2B                    ; '+'
        bz      p6q_plus
        movf    INDF0, 0, 0
        sublw   0x4F                    ; 'O'
        bz      p6q_ok
        movf    INDF0, 0, 0
        sublw   0x45                    ; 'E'
        bz      p6q_error
        return                          ; not protocol-like
p6q_plus:
        movlw   low str_cmgl
        movwf   TBLPTRL, 0
        movlw   high str_cmgl
        movwf   TBLPTRH, 0
        movlw   upper str_cmgl
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6q_hit
        movlw   low str_cmti
        movwf   TBLPTRL, 0
        movlw   high str_cmti
        movwf   TBLPTRH, 0
        movlw   upper str_cmti
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bz      p6q_hit
        movlw   low str_cme
        movwf   TBLPTRL, 0
        movlw   high str_cme
        movwf   TBLPTRH, 0
        movlw   upper str_cme
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6q_hit
        movlw   low str_cms
        movwf   TBLPTRL, 0
        movlw   high str_cms
        movwf   TBLPTRH, 0
        movlw   upper str_cms
        movwf   TBLPTRU, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bz      p6q_hit
        return
p6q_ok:
        movlw   0x01
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0          ; body[1]
        sublw   0x4B                    ; 'K'
        bnz     p6q_ret
        movf    INDF0, 0, 0             ; body[2]
        sublw   0x0D                    ; CR
        bnz     p6q_ret
        bra     p6q_hit
p6q_error:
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
        bz      p6q_hit
p6q_ret:
        return
p6q_hit:
        ; numeric index again (PRODL was clobbered by p6_prefix)
        movf    PIDX0, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     p6q_setstrike
        movf    PRODL, 0, 0
        mullw   0x0A
        movf    PIDX1, 0, 1
        andlw   0x0F
        addwf   PRODL, 1, 0
p6q_setstrike:
        movf    PRODL, 0, 0
        movwf   PSTRIKE, 1
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x0A                    ; LF: walk ends silently
        movwf   INDF0, 0
        bsf     PFLAGS, 4, 1
        return

; ---------------------------------------------------------------------------
; patch6_055_wrap: hook H5 at 0x028B2. F-E wrap judgment (design
; 5.3): reply sent -> count; consumed -> delete unless quarantined;
; +CMTI seen in drain -> count; else end. Max 8 activations.
; v7 plan C2: an activation that ends with nothing consumed
; (bit1=0, bit6=0, bit2=0 -- e.g. function_045 lost alignment
; on a non-header line) is retried once per firing after an
; F003 ring clear, still inside this wrap call, so the state-0
; drop after the wrap returns still happens exactly once.
; v7 plan D: bit1 is reset per activation here; 045_pre
; preserves it only across F055's internal second pass.
; ---------------------------------------------------------------------------
patch6_055_wrap:
        movlb   0x02
        clrf    PDCNT, 1
        bcf     PFLAGS, 7, 1            ; v7 plan C2: retry unused
p6wrap_loop:
        movlb   0x02
        bcf     PFLAGS, 1, 1            ; v7 plan D: per-activation reset
        call    F055, 0
        movlb   0x02
        btfsc   PFLAGS, 1, 1
        bra     p6wrap_cnt              ; reply sent: already deleted
        btfss   PFLAGS, 6, 1
        bra     p6wrap_bit2
        call    PCM_CHECK
        bnz     p6wrap_bit2             ; index invalid: not consumed
        btfsc   PFLAGS, 4, 1
        bra     p6wrap_cnt              ; quarantined: re-read next iter
        call    PCM_STRICT              ; strict delete
        movlb   0x02
        bra     p6wrap_cnt
p6wrap_bit2:
        movlb   0x02
        btfsc   PFLAGS, 2, 1
        bra     p6wrap_cnt
        ; v7 plan C2: nothing consumed and no drain +CMTI. If a
        ; body was consumed but its index was invalid (bit6=1),
        ; a retry would capture the same invalid index, so end.
        ; Otherwise retry F055 once after clearing the ring.
        btfsc   PFLAGS, 6, 1
        bra     p6wrap_done
        btfsc   PFLAGS, 7, 1            ; retry already used?
        bra     p6wrap_done
        bsf     PFLAGS, 7, 1
        movlb   0x02
        call    F003, 0                 ; ring clear (BSR=2, as in F055)
        bra     p6wrap_loop
p6wrap_cnt:
        movlb   0x02
        incf    PDCNT, 1, 1
        movf    PDCNT, 0, 1
        sublw   0x07
        bnc     p6wrap_done             ; 8 activations done
        bra     p6wrap_loop
p6wrap_done:
        movlb   0x02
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

        end
