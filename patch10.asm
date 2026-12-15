; TaxiCall G3 v10 patch (PIC18F8722, MPLAB C18 firmware)
; v9 plus the freeze fixes from v9-freeze-trace.md section 7
; (v9 real-device NG 2026-12-15: rdmem/wonw red-solid freeze,
; no reply; discrimination: red for a few seconds then green,
; so the list phase AT+CMGL="ALL" is the failing phase).
; v10 changes:
;  1. List phase uses the stock AT+CMGL="REC UNREAD" pointer
;     (ALL abolished); all-index capture + CMGR fetch kept.
;  2. Fallback: list empty with 0x2BA>0, alignment retries
;     exhausted, CMGR skip (result 6), or abnormal skip point
;     enter one v8 single-header scan activation (mode 3)
;     once per firing (re-armed by sent/delete progress).
;  3. 046 wrap re-reads the next line when the body line is
;     CR/LF-only (blank line before body), max 3 re-reads.
;  4. Capture guard PMIRROR save moved from the stack idiom
;     to a bank-4 scratch byte.
;  5. Session preservation: scan exit with 0x2BD==2 (H12
;     conversion) restores 0x2BD=1 once per F055 activation
;     on a fetched message, and clears 0x2BD on empty/error
;     results, so the send-phase tail never clears EEPROM
;     0xD0 (write mode) on a 2nd-pass empty re-list.
; See v10-report.md. The v9 header below is kept for the
; skeleton description; "ALL" mentions there are superseded
; by item 1 above.
; v8 plus the full-skeleton fixes from v8-ng-trace.md section 6,
; v9-cmgr-groundwork.md and the discrimination R results
; (v8-r-results.md, 2026-12-14): rapid-fire loss is UNREAD
; stranding (probe recovered the 3rd message: refire-side
; recovery failure is the main mechanism); the separate-firing
; R+8 loss is not recovered (different mechanism). Layered on
; v1+v2+v4+v5+v6+v7+v8. Placed at 0x64B0, replacing the patch8
; block in place. See v9-report.md.
;
; v9 changes:
;  1. CMGR replacement: the list phase runs CMGL="ALL" once and
;     captures every REC entry index (stat filter 'R', max 23,
;     array in bank-4 RAM 0x0400-0x0423); each index is then
;     fetched individually with AT+CMGR=<idx> and processed
;     through the stock hook/walk/send phase. The first CMGR
;     fetch happens inside the list activation so a session
;     (0x2BD) is never closed by a list-only activation.
;     CMGR ERROR/+CMS (index gone) skips the index. Header
;     prefix match accepts +CMG/+CSG (reference typo +CSGR).
;     M1 REC READ sweep is abolished (CMGR reads any stat).
;     Outside a wrap firing (system A registration mode) the
;     v8 single-header scan behavior is preserved (mode 0).
;  2. Result 2 (short body) is always abnormal; fingerprint
;     deletion is limited to result-0 normal reads with no
;     hook/walk reaction, two identical reads. Poison purge
;     abolished: abnormal reads are re-fetched (max 2 per
;     firing per index), then skipped for this firing with a
;     refire reserved; at 8 cumulative abnormal reads the
;     refire reservation stops (message left stored, retried
;     on the next natural firing, never deleted).
;  3. Result-5 alignment retry is reachable again (the v8 wrap
;     sublw double-apply defect is gone in the rewritten wrap;
;     every P046RES compare reloads W).
;  4. Refire guarantee: +CMTI counts (0x2BA) taken during a
;     firing are snapshot-compared at the consumer tail; the
;     snapshot is refreshed when a list phase completes, so
;     arrivals after the final list reserve a refire instead
;     of being cleared. Cursor exhaustion re-lists within the
;     firing (skipped indexes are bitmap-filtered), so backlog
;     is recovered even if a +CMTI line was eaten. CMGR fetch
;     cap 8 per firing and activation cap 32 escape to refire.
;  5. Session spin abolished: hook at 0x47AC treats the front
;     section entry as budget-expired (0x2BD=2, budget cleared)
;     and branches straight to 0x486A; the wrap re-listing
;     recovers session backlog. The internal 2nd pass enters
;     through the same hook and fetches the next index.
;  Maintained: G1/G2'/G3, F-F getter validation, plan-A guards,
;  re-verification reload 40, consumer gate, M2 protocol-body
;  detection, budget separation, F056 collection fix.
;
; Patch RAM: v8 RAM plus bank-4 block 0x0400-0x0423 (3-way
; scan on stock and v8 images: movlb values {2,3,0xF} only, no
; movff to/from 0x04xx, FSRxH immediate loads {2,3} only, lfsr
; bases 0x000/0xE00; boot RAM clear is boot-only; the stock
; front-section unbounded line store could reach 0x0400 but
; that section no longer runs, and the array is rebuilt by
; every list phase):
;   P9_IDX   0x0400-0x0416  captured index array (23 bytes)
;   P9_CNT   0x0417  captured count
;   P9_CUR   0x0418  cursor (next array slot to fetch)
;   P9_MODE  0x0419  0 inactive / 1 list / 2 CMGR
;   P9_SNAP  0x041A  0x2BA snapshot at last list completion
;   P9_FETCH 0x041B  CMGR fetches this firing
;   P9_LAST  0x041C  index currently/last fetched
;   P9_RETRY 0x041D  re-fetch P9_LAST next activation
;   P9_SKIP  0x041E-0x0421  skipped-index bitmap (index < 32)
;   P9_TMP   0x0422, P9_TMP2 0x0423  scratch
; Bank-4 offsets below are used with movlb 4 + banked ",1".
;
; PFLAGS (0x2FD) bits (v9 semantics):
;   0 = unused (cleared per activation),
;   1 = reply sent & deleted,
;   2 = +CMTI seen (drain or scan),
;   3 = drain aborted,
;   4 = abnormal read this activation (neutralized),
;   5 = normal read this activation,
;   6 = 046 consumed a line (result in {0,2,4}),
;   7 = refire requested (consumer tail keeps 0x2BA).
; patch6_045_pre preserves bits 7,1 across its clear; the wrap
; clears bit7 at firing entry and bit1 per activation.

        list    p=18f8722

F002    equ     0x0222          ; UART1 ring read (W=char or 0)
F003    equ     0x0262          ; UART1 ring clear (called with BSR=2)
F004    equ     0x0292          ; OK-line wait (W=1 if OK)
F012    equ     0x0928          ; 25x red blink error signal
F046    equ     0x2E12          ; SMS body read
F055    equ     0x478A          ; SMS processing (system B)
F056    equ     0x4E40          ; SMS send
F060    equ     0x5264          ; send ROM string
F061    equ     0x52A4          ; send RAM string
F076    equ     0x56A8          ; copy ROM string to RAM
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
WREG    equ     0xFE8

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
; bank-4 offsets (movlb 4)
P9_CNT  equ     0x17
P9_CUR  equ     0x18
P9_MODE equ     0x19
P9_SNAP equ     0x1A
P9_FETCH equ    0x1B
P9_LAST equ     0x1C
P9_RETRY equ    0x1D
P9_SKIP equ     0x1E            ; bitmap 0x1E-0x21
P9_TMP  equ     0x22
P9_TMP2 equ     0x23
P9_TMP3 equ     0x24
P10_GUARD equ   0x25            ; 0x0425 capture guard scratch (v10)
P10_FB  equ     0x26            ; 0x0426 fallback used this firing (v10)
P10_SESS equ    0x27            ; 0x0427 session restore arm/spent (v10)

        org     0x64B0

; ---------------------------------------------------------------------------
; patch6_045_pre: hook H1 at 0x02C7E (function_045's CMGL send).
; v10 modes (P9_MODE):
;  0 inactive (system A): v8 behavior, stacked pointer unchanged
;    (CMGL="REC UNREAD"), single-header scan.
;  1 list: stacked pointer unchanged (CMGL="REC UNREAD", v10:
;    ALL abolished after the v9 freeze), all-index capture.
;  3 fallback: stacked pointer unchanged, v8 single-header scan.
;  2 CMGR: build AT+CMGR=<idx> in RAM and send via F061; F060
;    is not called (function_045 pops the stacked pointer).
;    The fetched index is P9_LAST (retry) or array[P9_CUR]
;    (cursor advanced here, so a stock 2nd pass inside F055
;    fetches the next index and wrap judgment stays consistent).
; Preserves PFLAGS bits 7 (refire) and 1 (reply sent).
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
        andlw   0x82                    ; keep refire+sent
        movwf   PFLAGS, 1
        movlb   0x04
        movf    P9_MODE, 0, 1
        sublw   0x02
        bnz     p9pre_send              ; modes 0/1/3: stock pointer
        ; mode 2: CMGR fetch
        movf    P9_RETRY, 0, 1
        bnz     p9pre_fetch             ; re-fetch P9_LAST
        movf    P9_CUR, 0, 1
        subwf   P9_CNT, 0, 1            ; W = CNT - CUR
        bz      p9pre_tolist            ; exhausted: defensive relist
        bnc     p9pre_tolist
        movf    P9_CUR, 0, 1            ; LAST = array[CUR], CUR++
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   P9_LAST, 1
        incf    P9_CUR, 1, 1
p9pre_fetch:
        movlb   0x02
        call    p9_send_cmgr            ; uses P9_LAST, FETCH++
        movff   0x02FE, BSR
        return
p9pre_tolist:
        movlw   0x01
        movwf   P9_MODE, 1
        bra     p9pre_send
p9pre_send:
        movff   0x02FE, BSR
        call    F060, 0
        return

; ---------------------------------------------------------------------------
; p9_send_cmgr: build AT+CMGR=<P9_LAST> at 0x0323 (F076 copy +
; ASCII digits + CR/NUL, same RAM layout as PCM_DELETE) and send
; via F061 without draining the response. Sets PIDX/PIDXLEN from
; P9_LAST and increments P9_FETCH. Entry BSR=2, exit BSR=2.
; ---------------------------------------------------------------------------
p9_send_cmgr:
        movlb   0x04
        incf    P9_FETCH, 1, 1
        movf    P9_LAST, 0, 1
        movwf   P9_TMP, 1
        movlb   0x02
        ; numeric -> ASCII into PIDX (tens by subtraction)
        clrf    PIDXLEN, 1
        movlb   0x04
        movf    P9_TMP, 0, 1
        movlb   0x02
        movwf   PRODL, 0                ; value
        clrf    PRODH, 0                ; tens
p9sc_tens:
        movf    PRODL, 0, 0
        sublw   0x09
        bc      p9sc_ones               ; value < 10
        movlw   0x0A
        subwf   PRODL, 1, 0
        incf    PRODH, 1, 0
        bra     p9sc_tens
p9sc_ones:
        movf    PRODH, 0, 0
        bz      p9sc_one
        addlw   0x30
        movwf   PIDX0, 1
        movf    PRODL, 0, 0
        addlw   0x30
        movwf   PIDX1, 1
        movlw   0x02
        movwf   PIDXLEN, 1
        bra     p9sc_build
p9sc_one:
        movf    PRODL, 0, 0
        addlw   0x30
        movwf   PIDX0, 1
        movlw   0x01
        movwf   PIDXLEN, 1
p9sc_build:
        movlw   low str_cmgr_eq
        movwf   0x00, 0                 ; CRAM0
        movlw   high str_cmgr_eq
        movwf   0x01, 0
        movlw   upper str_cmgr_eq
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
        movlb   0x02
        movlw   0x2B                    ; digits at 0x032B
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PIDX0, 0, 1
        movwf   INDF0, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bnz     p9sc_cr
        incf    FSR0L, 1, 0
        movf    PIDX1, 0, 1
        movwf   INDF0, 0
p9sc_cr:
        incf    FSR0L, 1, 0
        movlw   0x0D
        movwf   INDF0, 0
        incf    FSR0L, 1, 0
        clrf    INDF0, 0
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F061, 0
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movlb   0x02
        return

; ---------------------------------------------------------------------------
; p9_skip_test / p9_skip_mark: skipped-index bitmap (index < 32).
; Entry BSR=2, W = index. Test returns Z=1 if skipped. Both
; clobber W/PRODL/PRODH/FSR0, exit BSR=2.
; ---------------------------------------------------------------------------
p9_skip_test:
        movwf   PRODL, 0
        sublw   0x1F
        bnc     p9st_no                 ; index >= 32: never skipped
        call    p9_skip_addr            ; FSR0 -> bitmap byte, PRODH = mask
        movf    INDF0, 0, 0
        andwf   PRODH, 0, 0
        bz      p9st_no
        clrw                            ; Z=1: skipped
        movlb   0x02
        return
p9st_no:
        iorlw   0x01                    ; Z=0 (W may be 0: force)
        movlb   0x02
        return
p9_skip_mark:
        movwf   PRODL, 0
        sublw   0x1F
        bnc     p9sm_out                ; index >= 32: cannot mark
        call    p9_skip_addr
        movf    PRODH, 0, 0
        iorwf   INDF0, 1, 0
p9sm_out:
        movlb   0x02
        return
p9_skip_addr:
        ; PRODL = index; FSR0 = 0x041E + (index>>3), PRODH = 1<<(index&7)
        movf    PRODL, 0, 0
        andlw   0x07
        movwf   PRODH, 0                ; bit count
        movlb   0x04
        movlw   0x01
        movwf   P9_TMP3, 1
p9sa_shift:
        movf    PRODH, 0, 0
        bz      p9sa_done
        bcf     0xD8, 0, 0              ; STATUS C = 0
        rlcf    P9_TMP3, 1, 1
        decf    PRODH, 1, 0
        bra     p9sa_shift
p9sa_done:
        movf    P9_TMP3, 0, 1
        movwf   PRODH, 0                ; mask
        movf    PRODL, 0, 0
        rrcf    PRODL, 1, 0
        rrcf    PRODL, 1, 0
        rrcf    PRODL, 1, 0
        movf    PRODL, 0, 0
        andlw   0x03
        addlw   0x1E
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        return

; ---------------------------------------------------------------------------
; p9_line_read: read one LF-terminated line into 0x0323 (first
; 80 chars stored, count in PRODH saturating 255). Budget is
; 0x2DB (caller presets; ISR decrements). Returns W=0 on line
; complete, W=5 on budget out. Entry/exit BSR=2.
; Clobbers W/PRODL/FSR0.
; ---------------------------------------------------------------------------
p9_line_read:
        clrf    PRODH, 0
p9lr_rd:
        clrwdt
        movlb   0x02
        movf    P2DB, 0, 1
        bnz     p9lr_rd2
        retlw   0x05
p9lr_rd2:
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p9lr_rd
        sublw   0x0A                    ; LF?
        bz      p9lr_ok
        movf    PRODH, 0, 0
        sublw   0x4F
        bnc     p9lr_cnt                ; count >= 80: no store
        movf    PRODH, 0, 0
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p9lr_cnt:
        movf    PRODH, 0, 0
        sublw   0xFF
        bz      p9lr_rd
        incf    PRODH, 1, 0
        bra     p9lr_rd
p9lr_ok:
        retlw   0x00

; ---------------------------------------------------------------------------
; p9_parse_sender: parse the stored header line (0x0323, count in
; PRODH) from offset 5: sender digits (quote count == 3) to
; 0x02AA/0x2BC, NUL-terminated. Same quote geometry for CMGL and
; CMGR headers. PIDX is not touched. Returns W=0 ok, W=4 sender
; >11 digits (0x2BC=0), W=5 malformed (line ends before quote 4).
; Entry/exit BSR=2. Clobbers W/PRODL/PRODH/PMIRROR/FSR0.
; ---------------------------------------------------------------------------
p9_parse_sender:
        movlb   0x02
        clrf    P2BC, 1
        clrf    PRODL, 0                ; quote count
        movlw   0x28                    ; FSR0 = 0x0328 (offset 5)
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        sublw   0x50
        bnc     p9ps_pcnt               ; count >= 80: parse 75 chars
        movf    PRODH, 0, 0
        addlw   0xFB                    ; count - 5
        bra     p9ps_pgo
p9ps_pcnt:
        movlw   0x4B                    ; 75
p9ps_pgo:
        movwf   PMIRROR, 1              ; parse chars remaining
p9ps_loop:
        movf    PMIRROR, 0, 1
        bz      p9ps_malformed
        movf    POSTINC0, 0, 0
        movwf   PRODH, 0                ; char
        decf    PMIRROR, 1, 1
        sublw   0x22                    ; '"'?
        bnz     p9ps_dig
        incf    PRODL, 1, 0
        movf    PRODL, 0, 0
        sublw   0x04
        bz      p9ps_done               ; quote >= 4: capture complete
        bra     p9ps_loop
p9ps_dig:
        movf    PRODH, 0, 0
        sublw   0x39
        bnc     p9ps_loop               ; char > '9'
        movf    PRODH, 0, 0
        sublw   0x2F
        bc      p9ps_loop               ; char < '0'
        movf    PRODL, 0, 0
        sublw   0x03
        bnz     p9ps_loop               ; only quote==3 is sender field
        movf    P2BC, 0, 1
        sublw   0xFF
        bz      p9ps_loop               ; already overlong
        movf    P2BC, 0, 1
        sublw   0x0B
        bz      p9ps_over               ; 12th digit
        movff   FSR0L, POSTINC1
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
        bra     p9ps_loop
p9ps_over:
        movlw   0xFF
        movwf   P2BC, 1
        bra     p9ps_loop
p9ps_done:
        movf    P2BC, 0, 1
        sublw   0xFF
        bz      p9ps_res4
        movf    P2BC, 0, 1
        addlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    INDF0, 0
        retlw   0x00
p9ps_res4:
        clrf    P2BC, 1
        retlw   0x04
p9ps_malformed:
        retlw   0x05

; ---------------------------------------------------------------------------
; patch9_scan: hook at 0x02C86 (function_045 budget load). The
; caller at 0x2C8A branches to the original exit at 0x2DFA with
; W = result; the result is also stored in P046RES.
;  mode 0 (system A): v8 single-header scan (p9s_single below).
;  mode 1 (list): CMGL="REC UNREAD" response (v10); capture REC index
;    (stat 'R', max 23, skip-bitmap and duplicates filtered),
;    128-line cap, budget 255 then 100 ticks/line. On OK the
;    0x2BA snapshot is refreshed; empty list -> result 1,
;    otherwise the first index is fetched by CMGR inside this
;    same activation (session close avoidance) and the CMGR
;    header scan runs. ERROR-class/budget -> result 5.
;  mode 3 (fallback): v8 single-header scan (p9s_single).
;  mode 2 (CMGR): header scan for the AT+CMGR response sent by
;    045_pre. +CMG/+CSG header -> sender parse (result 0/4/5);
;    OK/ERROR-class before header -> result 6 (index gone,
;    skip); budget/32-line cap -> result 5. +CMTI lines are
;    counted into 0x2BA/bit2 in both modes.
; ---------------------------------------------------------------------------
patch9_scan:
        movff   BSR, 0x02FE
        movlb   0x04
        movf    P9_MODE, 0, 1
        bnz     p10s_not0
        goto    p9s_single              ; mode 0: system A
p10s_not0:
        sublw   0x01
        bnz     p10s_not1
        bra     p9_scan_list            ; mode 1: list capture
p10s_not1:
        movf    P9_MODE, 0, 1
        sublw   0x02
        bnz     p10s_single3
        bra     p9_scan_cmgr            ; mode 2: CMGR header
p10s_single3:
        goto    p9s_single              ; mode 3: fallback single scan

; --- list phase ---
p9_scan_list:
        movlb   0x04
        clrf    P9_CNT, 1
        clrf    P9_CUR, 1
        movlb   0x02
        clrf    PMIRROR, 1              ; completed-line count
        movlw   0xFF
        movwf   P2DB, 1
p9sl_line:
        call    p9_line_read
        iorlw   0x00
        bnz     p9sl_res5               ; budget out
        movff   PRODH, 0x0423           ; count -> P9_TMP2
        call    p9_line_cmgl
        bz      p9sl_header
        call    p9_line_cmti
        bz      p9sl_cmti
        call    p9_line_endclass        ; W=1 OK, W=2 ERROR-class
        sublw   0x01
        bz      p9sl_ok
        movf    PRODL, 0, 0             ; endclass result saved in PRODL
        sublw   0x02
        bz      p9sl_res5
        bra     p9sl_next
p9sl_cmti:
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
        bra     p9sl_next
p9sl_header:
        call    p9_list_capture         ; parse index+stat, maybe store
        bra     p9sl_next
p9sl_next:
        movlb   0x02
        incf    PMIRROR, 1, 1
        movf    PMIRROR, 0, 1
        sublw   0x80                    ; 128 lines
        bz      p9sl_res5
        movlw   0x64                    ; 100 ticks per line
        movwf   P2DB, 1
        bra     p9sl_line
p9sl_ok:
        movlb   0x02
        movf    P2BA, 0, 1              ; refresh refire snapshot
        movlb   0x04
        movwf   P9_SNAP, 1
        movf    P9_CNT, 0, 1
        bnz     p9sl_fetch
        movlw   0x01                    ; empty list
        goto    p8s_out
p9sl_fetch:
        movlw   0x02
        movwf   P9_MODE, 1
        clrf    P9_RETRY, 1
        movf    0x00, 0, 1              ; array[0] (bank4 offset 0)
        movwf   P9_LAST, 1
        movlw   0x01
        movwf   P9_CUR, 1
        movlb   0x02
        call    p9_send_cmgr
        bra     p9_scan_cmgr
p9sl_res5:
        movlb   0x04
        movf    P9_CNT, 0, 1
        bnz     p9sl_ok                 ; partial capture: process it,
                                        ; re-list recovers the rest
        movlw   0x05
        goto    p8s_out

; p9_list_capture: parse stored +CMGL header line (count in
; P9_TMP2): index digits before first quote, stat char after it.
; Stores the index if stat=='R', 1-2 digits, count < 23, not
; skip-bitmapped, not already captured. Entry/exit BSR=2.
p9_list_capture:
        movff   0x02FC, 0x0425          ; guard list line count (PMIRROR)
                                        ; v10: bank-4 scratch, not stack
        movlb   0x04
        clrf    P9_TMP, 1               ; value
        clrf    P9_TMP3, 1              ; digit count
        movlb   0x02
        movlw   0x28                    ; FSR0 = 0x0328 (offset 5)
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movff   0x0423, PRODH           ; count
        movf    PRODH, 0, 0
        sublw   0x50
        bnc     p9lc_pcnt
        movf    PRODH, 0, 0
        addlw   0xFB
        bra     p9lc_pgo
p9lc_pcnt:
        movlw   0x4B
p9lc_pgo:
        movwf   PMIRROR, 1              ; remaining (line count clobbered;
                                        ; caller reloads cap accounting
                                        ; via P9_TMP2-independent path)
p9lc_loop:
        movf    PMIRROR, 0, 1
        bz      p9lc_out                ; no quote: ignore entry
        movf    POSTINC0, 0, 0
        movwf   PRODH, 0                ; char
        decf    PMIRROR, 1, 1
        sublw   0x22                    ; '"'?
        bz      p9lc_stat
        movf    PRODH, 0, 0
        sublw   0x39
        bnc     p9lc_loop               ; > '9': skip char
        movf    PRODH, 0, 0
        sublw   0x2F
        bc      p9lc_loop                ; < '0': skip char
        movlb   0x04
        incf    P9_TMP3, 1, 1           ; digit count++
        movf    P9_TMP, 0, 1
        mullw   0x0A
        movf    PRODL, 0, 0
        movwf   P9_TMP, 1
        movf    PRODH, 0, 0
        andlw   0x0F
        addwf   P9_TMP, 1, 1
        movlb   0x02
        bra     p9lc_loop
p9lc_stat:
        movf    PMIRROR, 0, 1
        bz      p9lc_out
        movf    INDF0, 0, 0             ; stat first char
        sublw   0x52                    ; 'R' (REC UNREAD / REC READ)
        bnz     p9lc_out
        movlb   0x04
        movf    P9_TMP3, 0, 1
        bz      p9lc_out                ; no digits
        sublw   0x02
        bnc     p9lc_out                ; > 2 digits
        movf    P9_CNT, 0, 1
        sublw   0x17                    ; 23
        bz      p9lc_out
        movf    P9_TMP, 0, 1
        movlb   0x02
        call    p9_skip_test            ; W = value; mask uses P9_TMP3
        bz      p9lc_out
        ; duplicate search
        movlb   0x04
        clrf    P9_TMP3, 1              ; i = 0 (digit count dead)
p9lc_dup:
        movf    P9_TMP3, 0, 1
        subwf   P9_CNT, 0, 1            ; W = CNT - i
        bz      p9lc_store
        movf    P9_TMP3, 0, 1
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        subwf   P9_TMP, 0, 1            ; W = value - array[i]
        bz      p9lc_out                ; duplicate
        incf    P9_TMP3, 1, 1
        bra     p9lc_dup
p9lc_store:
        movf    P9_CNT, 0, 1
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    P9_TMP, 0, 1
        movwf   INDF0, 0
        incf    P9_CNT, 1, 1
p9lc_out:
        movff   0x0425, 0x02FC          ; restore guarded line count
        movlb   0x02
        return

; --- CMGR header phase ---
p9_scan_cmgr:
        movlb   0x02
        clrf    PMIRROR, 1
        movlw   0xFF
        movwf   P2DB, 1
p9sc_line:
        call    p9_line_read
        iorlw   0x00
        bnz     p9sc_res5
        movff   PRODH, 0x0423           ; count
        call    p9_line_cmti
        bz      p9sc_cmti
        call    p9_line_cmgrhdr
        bz      p9sc_header
        call    p9_line_endclass
        iorlw   0x00
        bnz     p9sc_res6               ; OK/ERROR before header: skip
        bra     p9sc_next
p9sc_cmti:
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
        bra     p9sc_next
p9sc_header:
        movff   0x0423, PRODH           ; count
        call    p9_parse_sender         ; W = 0/4/5
        goto    p8s_out
p9sc_next:
        movlb   0x02
        incf    PMIRROR, 1, 1
        movf    PMIRROR, 0, 1
        sublw   0x20                    ; 32 lines
        bz      p9sc_res5
        movlw   0x64
        movwf   P2DB, 1
        bra     p9sc_line
p9sc_res6:
        movlw   0x06
        goto    p8s_out
p9sc_res5:
        movlw   0x05
        goto    p8s_out

; p9_line_cmgl / p9_line_cmti: Z=1 if stored line (count in
; P9_TMP2) starts with +CMGL / +CMTI. Entry/exit BSR=2.
p9_line_cmgl:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x04
        bc      p9ll_no                 ; count < 5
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
        return                          ; Z from p6_prefix
p9_line_cmti:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x04
        bc      p9ll_no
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
        return
p9ll_no:
        iorlw   0x01                    ; Z=0
        return

; p9_line_cmgrhdr: Z=1 if stored line starts +CMG or +CSG
; (reference typo +CSGR tolerance). Entry/exit BSR=2.
p9_line_cmgrhdr:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x03
        bc      p9ll_no                 ; count < 4
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x2B                    ; '+'
        bnz     p9ll_no
        movf    POSTINC0, 0, 0
        sublw   0x43                    ; 'C'
        bnz     p9ll_no
        movf    POSTINC0, 0, 0
        movwf   PRODH, 0
        sublw   0x4D                    ; 'M'
        bz      p9lh_g
        movf    PRODH, 0, 0
        sublw   0x53                    ; 'S'
        bnz     p9ll_no
p9lh_g:
        movf    INDF0, 0, 0
        sublw   0x47                    ; 'G'
        bnz     p9ll_no
        iorlw   0x00                    ; Z=1
        return

; p9_line_endclass: classify stored line (count in P9_TMP2) as
; response terminator. Returns W=1 OK exact, W=2 ERROR/+CME/
; +CMS, W=0 other; result also left in PRODL. Entry/exit BSR=2.
p9_line_endclass:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x02
        bz      p9le_okchk
        movf    PRODH, 0, 0
        sublw   0x03
        bnz     p9le_err
        movlw   0x25
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bnz     p9le_err
p9le_okchk:
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x4F                    ; 'O'
        bnz     p9le_err
        movf    INDF0, 0, 0
        sublw   0x4B                    ; 'K'
        bnz     p9le_err
        movlw   0x01
        movwf   PRODL, 0
        return
p9le_err:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x04
        bc      p9le_cme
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
        bz      p9le_iserr
p9le_cme:
        movff   0x0423, PRODH
        movf    PRODH, 0, 0
        sublw   0x03
        bc      p9le_other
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
        bz      p9le_iserr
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
        bz      p9le_iserr
p9le_other:
        clrf    PRODL, 0
        retlw   0x00
p9le_iserr:
        movlw   0x02
        movwf   PRODL, 0
        return

; --- mode 0: v8 single-header scan (system A) ---
p9s_single:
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
        movwf   PRODH, 0                ; save scan result (v10)
        movlb   0x04
        movf    P9_MODE, 0, 1
        bz      p10s_out                ; mode 0: stock behavior
        movlb   0x02
        movf    0xBD, 0, 1              ; session state 0x2BD
        sublw   0x02
        bnz     p10s_out                ; not an H12-converted session
        movf    PRODH, 0, 0
        bnz     p10s_clear              ; empty/error: F055 exits cleanly,
                                        ; write mode (EEPROM 0xD0) kept
        movlb   0x04
        movf    P10_SESS, 0, 1
        sublw   0x01
        bnz     p10s_out                ; restore spent: tail closes (bounded)
        movlw   0x02
        movwf   P10_SESS, 1             ; spent (internal-pass loop breaker)
        movlb   0x02
        movlw   0x01
        movwf   0xBD, 1                 ; session preserved for send tail
        bra     p10s_out
p10s_clear:
        movlb   0x04
        movlw   0x02
        movwf   P10_SESS, 1
        movlb   0x02
        clrf    0xBD, 1                 ; F055 exits before send phase
p10s_out:
        movlb   0x02
        movf    PRODH, 0, 0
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
        movlb   0x04
        movf    P9_MODE, 0, 1
        movlb   0x02
        bz      p9w_body                ; mode 0: v8 behavior
        movf    P046RES, 0, 1
        bz      p9w_body                ; header captured: read body
        ; no-body activation (list empty / CMGR skip / scan
        ; result 4/5): F055 session path may still call here;
        ; neutralize the body so hook/walk stay silent.
        bcf     PFLAGS, 5, 1
        bcf     PFLAGS, 6, 1
        bcf     PFLAGS, 4, 1
        movf    P046RES, 0, 1
        sublw   0x04
        bnz     p9w_neutral
        bsf     PFLAGS, 4, 1            ; sender >11: abnormal bucket
p9w_neutral:
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x0A
        movwf   POSTINC0, 0
        clrf    INDF0, 0
        movf    P046RES, 0, 1           ; W = scan result
        movff   0x02FE, BSR
        return
p9w_body:
        movlb   0x04
        movf    P9_MODE, 0, 1
        sublw   0x03
        bnz     p10w_reread_init
        movlb   0x02
        call    p8_idxnum               ; fallback: LAST = captured index
        movf    PRODL, 0, 0
        sublw   0xFE
        bz      p10w_reread_init        ; invalid capture: keep LAST
        movlb   0x04
        movf    PRODL, 0, 0
        movwf   P9_LAST, 1
p10w_reread_init:
        movlb   0x04
        clrf    P9_TMP, 1               ; blank-line re-read count (v10)
p10w_read:
        movlb   0x02
        setf    P2DB, 1                 ; budget separation: 046 reload
        call    F046, 0                 ; W = result
        movwf   PRODL, 0
        movf    PRODL, 0, 0
        sublw   0x02
        bnz     p10w_done               ; only result 2 can be a blank line
        movlb   0x04
        movf    P9_TMP, 0, 1
        sublw   0x03
        bz      p10w_done               ; re-read cap (3) reached
        movlb   0x02
        movf    P2BB, 0, 1              ; body length
        bz      p10w_reread             ; empty line: read next line
        movwf   PRODH, 0
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
p10w_blank:
        movf    POSTINC0, 0, 0
        xorlw   0x0D                    ; CR?
        bz      p10w_blank_next
        xorlw   0x07                    ; char^CR^0x07 = char^LF
        bnz     p10w_done               ; real short body: keep result 2
p10w_blank_next:
        decfsz  PRODH, 1, 0
        bra     p10w_blank
p10w_reread:
        movlb   0x04
        incf    P9_TMP, 1, 1
        bra     p10w_read               ; next line is the body
p10w_done:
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
        bz      p8w_abn                 ; v9: result2 always abnormal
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
; patch6_055_wrap: hook H5 at 0x028B2. v9 firing state machine:
;  entry: mode=list, array/cursor/fetch/retry/skip-bitmap clear,
;    0x2BA snapshot taken, activation cap 32, CMGR fetch cap 8.
;  per activation judgment (every P046RES compare reloads W;
;    the v8 sublw double-apply defect is gone):
;   - reply sent & deleted (bit1): clear fingerprint, advance.
;   - normal read (bit5), no reply: fingerprint match -> strict
;     delete + advance; else store fingerprint, re-fetch same
;     index (result-0 two-read confirmation only; result 2 is
;     abnormal and never reaches here).
;   - abnormal read (bit4) / scan result 4: per-index bucket;
;     re-fetch while per-firing < 2; then skip this firing
;     (bitmap) with refire reserved, unless cumulative >= 8
;     (poison purge abolished: left stored, no refire chain).
;   - CMGR skip (result 6): index gone, advance.
;   - list empty (result 1): firing done.
;   - alignment (result 5): F003 + retry same phase/index up
;     to 3 (bit2 +CMTI seen retries without counting); then
;     refire + done.
;  cursor exhausted -> re-list inside the firing (skipped
;  indexes bitmap-filtered), so backlog arriving during the
;  firing is recovered even if its +CMTI line was eaten.
;  fetch/activation cap hit with work pending -> refire + done.
;  done: mode=0; consumer tail honors bit7 / snapshot change.
; ---------------------------------------------------------------------------
patch6_055_wrap:
        movlb   0x02
        clrf    PDCNT, 1
        bcf     PFLAGS, 7, 1            ; refire = 0
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   ABN_SNAP, 1
        movf    FP_STATE, 0, 1
        andlw   0x9F                    ; alignment retries = 0
        movwf   FP_STATE, 1
        movlb   0x04
        movlw   0x01
        movwf   P9_MODE, 1              ; list phase
        clrf    P9_CNT, 1
        clrf    P9_CUR, 1
        clrf    P9_FETCH, 1
        clrf    P9_RETRY, 1
        clrf    P9_SKIP, 1
        clrf    P9_SKIP+1, 1
        clrf    P9_SKIP+2, 1
        clrf    P9_SKIP+3, 1
        clrf    P10_FB, 1               ; fallback re-armed per firing (v10)
        movlb   0x02
        movf    P2BA, 0, 1
        movlb   0x04
        movwf   P9_SNAP, 1
p9wrap_loop:
        movlb   0x04
        clrf    P10_SESS, 1             ; session restore re-armed (v10)
        movlb   0x02
        bcf     PFLAGS, 1, 1            ; per-activation reply reset
        call    F055, 0
        movlb   0x02
        incf    PDCNT, 1, 1
        btfsc   PFLAGS, 1, 1
        bra     p9wrap_sent
        btfsc   PFLAGS, 5, 1
        bra     p9wrap_normal
        btfsc   PFLAGS, 4, 1
        bra     p9wrap_abn
        movf    P046RES, 0, 1
        sublw   0x06
        bnz     p10wrap_not6
        goto    p10wrap_res6            ; CMGR index gone / CMGR rejected
p10wrap_not6:
        movf    P046RES, 0, 1
        sublw   0x01
        bnz     p9wrap_notdone
        goto    p10wrap_res1            ; list empty (fallback check, v10)
p9wrap_notdone:
        movf    P046RES, 0, 1
        sublw   0x05
        bz      p9wrap_align
        bra     p9wrap_done             ; other: stop safely
p9wrap_sent:
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
        movlb   0x04
        clrf    P9_RETRY, 1
        clrf    P10_FB, 1               ; progress re-arms fallback (v10)
        bra     p9wrap_next
p9wrap_skip:
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
        movlb   0x04
        clrf    P9_RETRY, 1
        bra     p9wrap_next
p9wrap_normal:
        movlb   0x04
        movf    P9_LAST, 0, 1
        movlb   0x02
        movwf   PRODL, 0                ; fingerprint index
        call    p8_fp_match
        bnz     p9wrap_store
        call    PCM_STRICT              ; two identical normal reads
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
        movlb   0x04
        clrf    P9_RETRY, 1
        clrf    P10_FB, 1               ; progress re-arms fallback (v10)
        bra     p9wrap_next
p9wrap_store:
        movlb   0x04
        movf    P9_LAST, 0, 1
        movlb   0x02
        movwf   PRODL, 0
        call    p8_fp_store
        movf    FP_STATE, 0, 1
        andlw   0x10                    ; normal read resets abnormal
        movwf   FP_STATE, 1             ; total (keep normal-seen)
        clrf    ABN_SNAP, 1
        movlb   0x04
        movlw   0x01
        movwf   P9_RETRY, 1             ; re-fetch same index
        bra     p9wrap_next
p9wrap_abn:
        movlb   0x04
        movf    P9_LAST, 0, 1
        movlb   0x02
        movwf   PRODL, 0                ; bucket index
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0
        bz      p9wrap_abn2
        movf    PRODL, 0, 0             ; new index bucket
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        clrf    ABN_SNAP, 1
p9wrap_abn2:
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        incf    PRODL, 1, 0             ; cumulative++
        movf    FP_STATE, 0, 1
        andlw   0xF0
        iorwf   PRODL, 0, 0
        movwf   FP_STATE, 1
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   PRODL, 0                ; cumulative
        movf    ABN_SNAP, 0, 1
        subwf   PRODL, 0, 0             ; W = cumulative - snapshot
        sublw   0x01
        bnc     p9wrap_abnskip          ; per-firing >= 2: skip
        movf    FP_STATE, 0, 1
        andlw   0x0F
        sublw   0x07
        bnc     p9wrap_abnskip          ; cumulative >= 8: skip
        movlb   0x04
        movlw   0x01
        movwf   P9_RETRY, 1             ; re-fetch same index
        bra     p9wrap_next
p9wrap_abnskip:
        movlb   0x04
        movf    P9_MODE, 0, 1
        sublw   0x02
        bnz     p10wrap_abnskip_go       ; only CMGR-phase abnormal falls back
        movf    P10_FB, 0, 1
        bz      p10wrap_fallback
p10wrap_abnskip_go:
        movlb   0x04
        movf    P9_LAST, 0, 1
        movlb   0x02
        call    p9_skip_mark            ; filter from re-list
        movlb   0x02
        movf    FP_STATE, 0, 1
        andlw   0x0F
        sublw   0x07
        bnc     p9wrap_abngiveup        ; cumulative >= 8: no refire
        bsf     PFLAGS, 7, 1            ; refire reserved (no purge)
p9wrap_abngiveup:
        movlb   0x04
        clrf    P9_RETRY, 1
        bra     p9wrap_next
p9wrap_align:
        btfsc   PFLAGS, 2, 1
        bra     p9wrap_alignretry       ; +CMTI seen: retry uncounted
        movf    FP_STATE, 0, 1
        andlw   0x60
        sublw   0x60
        bz      p9wrap_alignend         ; retries == 3
        movlw   0x20
        addwf   FP_STATE, 1, 1          ; retries++
p9wrap_alignretry:
        movlb   0x02
        call    F003, 0
        movlb   0x04
        movf    P9_MODE, 0, 1
        sublw   0x02
        bnz     p9wrap_next             ; list phase: list again
        movlw   0x01
        movwf   P9_RETRY, 1             ; CMGR phase: same index
        bra     p9wrap_next
p9wrap_alignend:
        movlb   0x04
        movf    P10_FB, 0, 1
        bz      p10wrap_fallback        ; one fallback activation (v10)
        movlb   0x02
        bsf     PFLAGS, 7, 1
        bra     p9wrap_done
p9wrap_next:
        movlb   0x02
        movf    PDCNT, 0, 1
        sublw   0x20                    ; 32 activations
        bz      p9wrap_cap
        movlb   0x04
        movf    P9_RETRY, 0, 1
        bnz     p9wrap_fetchcap         ; CMGR refetch / fallback head re-read
        movf    P9_MODE, 0, 1
        sublw   0x03
        bnz     p10wrap_next_list
        movlw   0x01
        movwf   P9_MODE, 1              ; fallback done: back to list phase
        bra     p9wrap_loop
p10wrap_next_list:
        movf    P9_CUR, 0, 1
        subwf   P9_CNT, 0, 1            ; W = CNT - CUR
        bz      p9wrap_relist
        bnc     p9wrap_relist
p9wrap_fetchcap:
        movf    P9_FETCH, 0, 1
        sublw   0x07                    ; 8 CMGR fetches per firing
        bnc     p9wrap_cap
        bra     p9wrap_loop
p9wrap_relist:
        movlw   0x01
        movwf   P9_MODE, 1              ; re-list for backlog
        bra     p9wrap_loop
p9wrap_cap:
        movlb   0x02
        bsf     PFLAGS, 7, 1            ; work pending: refire
        bra     p9wrap_done
; v10 fallback entry: one v8 single-header scan activation
; (mode 3). Entered from list-empty with 0x2BA>0, alignment
; retries exhausted, CMGR skip (result 6), or the CMGR-phase
; abnormal skip point; once per firing unless sent/delete
; progress re-arms P10_FB. Activation cap still applies.
p10wrap_res6:
        movlb   0x04
        movf    P10_FB, 0, 1
        bz      p10wrap_fallback
        goto    p9wrap_skip
p10wrap_res1:
        movlb   0x02
        movf    P2BA, 0, 1
        bz      p9wrap_done
        movlb   0x04
        movf    P10_FB, 0, 1
        bnz     p9wrap_done
        bra     p10wrap_fallback
p10wrap_fallback:
        movlb   0x02
        movf    PDCNT, 0, 1
        sublw   0x20                    ; 32 activations
        bz      p9wrap_cap
        movlb   0x04
        movlw   0x01
        movwf   P10_FB, 1
        movlw   0x03
        movwf   P9_MODE, 1
        clrf    P9_RETRY, 1
        bra     p9wrap_loop
p9wrap_done:
        movlb   0x04
        clrf    P9_MODE, 1              ; inactive (system A safe)
        clrf    P9_RETRY, 1
        movlb   0x02
        return

; ---------------------------------------------------------------------------
; patch9_ctail: hook at 0x28C6 (consumer tail; replaces clrf 0x2BA
; + bcf 0x8F,3). Refire is reserved (0x2BA kept nonzero, display
; timer 1055 ticks reloaded, +CMTI LED parameters) when the wrap
; requested it (PFLAGS bit7) OR 0x2BA changed since the last
; list completion snapshot (arrivals after the final list are
; never cleared silently). Otherwise 0x2BA is cleared as stock.
; Shoulders bcf 0x8F,3.
; ---------------------------------------------------------------------------
patch9_ctail:
        movff   BSR, 0x02FE
        movlb   0x02
        btfsc   PFLAGS, 7, 1
        bra     p9ct_refire
        movf    P2BA, 0, 1
        movlb   0x04
        subwf   P9_SNAP, 0, 1           ; W = snapshot - 0x2BA
        movlb   0x02
        bz      p9ct_clear              ; unchanged: stock clear
p9ct_refire:
        bcf     PFLAGS, 7, 1
        movf    P2BA, 0, 1
        bnz     p9ct_timer
        incf    P2BA, 1, 1
p9ct_timer:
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
        bra     p9ct_out
p9ct_clear:
        clrf    P2BA, 1
p9ct_out:
        bcf     0x8F, 3, 0              ; shoulder (SWDTE restore)
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch9_cmgd: hook H4 at 0x04FCE (function_056 CMGS-success tail).
; v8: delete the captured message only on a NORMAL read
; (PFLAGS bit5) with a valid index, and mark reply-sent (bit1)
; only then. No delete-all fallback: contexts without a normal
; read (boot "reboot completed" send) rely on the stock boot
; clear at 0x1CEA.
; ---------------------------------------------------------------------------
patch9_cmgd:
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
; patch9_f056_fix: hook at 0x4FB2 (function_056 completion
; mismatch path; replaces call F012 + call F003 + bra collect).
; Shoulders F012 + F003, resets the collection index local[1]=0,
; and returns; the caller then branches to the '+' wait at
; 0x4EE2 (budget reloaded there), so a +CMTI arriving before
; +CMGS no longer wedges the collection buffer head.
; ---------------------------------------------------------------------------
patch9_f056_fix:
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
        movlw   0x00                    ; clear bank-4 v9 state
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movlw   0x28                    ; 0x0400-0x0427 (v10 state incl.)
p9boot_clr:
        clrf    POSTINC0, 0
        decfsz  WREG, 1, 0
        bra     p9boot_clr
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
; ---------------------------------------------------------------------------
; patch9_spin: hook at 0x47AC (F055 front-section entry label_840;
; caller branches to 0x486A after the call). Session state
; 0x2BD==1 is treated as budget-expired (0x2BD=2, budget
; 0x2EC/ED cleared) so the ~120 s +CMTI front wait never runs;
; the wrap re-listing recovers session backlog. Other states
; pass through. Exit BSR=2.
; ---------------------------------------------------------------------------
patch9_spin:
        movlb   0x02
        decf    0xBD, 0, 1              ; 0x2BD == 1?
        bnz     p9spin_out
        movlw   0x02
        movwf   0xBD, 1
        clrf    0xEC, 1                 ; session budget clear
        clrf    0xED, 1
        movlb   0x04
        movf    P10_SESS, 0, 1
        bnz     p9spin_bsr              ; spent: do not re-arm this activation
        movlw   0x01
        movwf   P10_SESS, 1             ; arm one session restore (v10)
p9spin_bsr:
        movlb   0x02
p9spin_out:
        return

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
str_cmgr_eq: db "AT+CMGR=", 0

        end
