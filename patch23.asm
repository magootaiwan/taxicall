; TaxiCall G3 v23 patch (PIC18F8722, MPLAB C18 firmware)
; v23 (2026-12-21): restore the settings report after woffw.
; v22 hardware: wonw -> concatenated settings -> woffw gave
; only "Write mode is OFF" (DG-marked), no report after OFF
; (settings and dialling themselves were normal). Cause is
; the known v11 session deviation: patch11_spin converts
; session state 0x2BD 1->2 at the F055 front section and
; patch11_045call closes the session RAM (0x2BD=0) on the
; empty internal re-listing, preserving EEPROM write mode
; (0xD0) but losing the stock session state. A later woffw
; therefore reaches the stock W handler (0x4BCE) with
; 0x2BD=0 and takes the "Write mode is OFF" text path
; (0x4C1A) instead of the report path (frame[2]=2,
; 0x2BD=2 at 0x4C46, report generation 0x39BC from the
; send-phase gate 0x4DF6/0x4DF8). v23 keeps the spin
; avoidance and the 0x2BD=0 close (so rdmem during a
; session still answers promptly through the R gate
; 0x4D32-0x4D38, and EEPROM write mode is preserved
; across settings), and remembers the open session in a
; separate patch flag: P11FLAGS bit3 (session-armed),
; set by patch11_spin when it converts 0x2BD 1->2 (which
; only a successful wonw can have produced). A new hook
; at 0x4C14 (patch23_woffw, replacing the stock
; movlb/movf/bnz session test in the W handler's
; write-mode-now-off branch) then decides: 0x2BD!=0 keeps
; the exact stock path (0x4C46, concatenated wonw..woffw
; in one body); 0x2BD=0 with session-armed emulates the
; stock 0x2BD=1 close (frame[2]=2, 0x2BD=2, budget
; cleared) and enters the send phase 0x4D4E, so the stock
; gate generates the settings report and clears EEPROM
; 0xD0; 0x2BD=0 without session-armed keeps the stock
; "Write mode is OFF" text (woffw with no preceding wonw).
; The armed flag is cleared on every woffw close and at
; boot; it has no timeout, matching the v11 deviation
; that EEPROM write mode itself now persists until woffw
; (stock ~120 s session auto-timeout remains lost).
; Marker " V23" / " DG! V23". CNMI strings are unchanged
; from v22 (AT+CNMI=1,1,0,0,0, expectation +CNMI: 1,1);
; the make script stage 17 touches no program-area byte
; except re-pointing hooks at the shifted patch23 symbols
; and the new 6-byte woffw hook at 0x4C14.
; Everything else is the v22 form:
; v22 (2026-12-21): hourly insurance poll on top of the v21
; notification form. v21 hardware: rdmem single answered
; immediately (notification route works for a single
; message), but rdmem->reboot gave the report only, DG
; h=00 b=FF---: with CNMI mode=1/mt=1 the second message
; does not appear in the listing, so the bounded capture
; relaxation alone does not recover it (5 min insurance
; poll recovery also not observed). User decision
; 2026-12-21: keep CNMI=1,1 immediate response (v21 form),
; accept the rdmem-then-reboot second-message loss by
; operational avoidance, and stretch the periodic
; re-listing poll to about 1 hour so that (a) the empty-
; poll red appears only a few seconds per hour and (b) a
; stored-SMS backlog / full storage is swept by the normal
; consumer firing (UNREAD listing + REC READ sweep +
; per-index deletion) at least hourly, freeing space so a
; later reboot SMS can be stored and processed. 1 hour at
; 23.7 ms/tick is 151899 ticks (0x02515B), beyond the old
; 16-bit countdown, so the countdown becomes 24-bit:
; POLL_X (bits16-23) reuses the Q_BODY tail byte 0x04D5
; and the queued-body capture cap drops 146 -> 145 chars
; (0x91 -> 0x90 at both cap sites; queue copy-out is
; bounded by Q_BLEN). All three reload sites (consumer
; tail / boot init / poll arm) write X,H,L in that order
; (X first, so a tick ISR between the writes can never
; see a fake zero); the tick ISR decrements all 24 bits
; saturating at 0; the poll zero test reads X,H,L in that
; order (a tick between the reads cannot fake zero).
; Everything else is the v20 diagnostic edition:
; Hardware showed the
; second message IS stored and its +CMGL header reaches the
; drain (h=01), yet the drain body line did not pass the
; exact "reboot" check (p=0, k=0) and the post-reply listing
; did not recover it either. v20 adds the two missing records
; plus a bounded capture relaxation, and nothing else:
;  1. DG b=<len><first3>: the last line consumed in drain
;     EXPECT_BODY state (full length, saturating FF, FF=none
;     this drain; first 3 chars raw, shown printable or '.',
;     '-' beyond the line length). Display only.
;  2. DG s=<8 entries>: per-activation function_045 results
;     of the last firing in which a reply was sent, one hex
;     digit each (result 0-5, +8 in the REC READ phase, '-'
;     unused, '+' in slot 8 if more than 8 activations ran).
;     The current firing builds a separate sequence; it is
;     committed to the displayed one only at wrap end and
;     only if a send happened, so empty poll firings cannot
;     overwrite it and the post-reply listing results of the
;     reply firing are read in the NEXT report (the DG line
;     is appended at send time, before those listings run).
;  3. Drain reboot capture relaxed in a bounded way: first
;     6 chars "reboot" with total char count 7 (7th not CR)
;     or 8 also captures, declared by PEND_RB bit1 (DG p=
;     bit1, sticky since boot; bit0 = pending as before, so
;     p=1 exact pending, p=3 relaxed pending, p=2 relaxed
;     captured earlier, p=0 none). Exact form (count 6, or
;     7 with CR) is unchanged and does not set bit1. The
;     relaxation applies only to drain lines (EXPECT_BODY,
;     EXPECT_HEADER-other, partial), never to the walk body.
; RAM: bank 4 is fully allocated. v20 shrank Q_BODY from
; 160 to 146 chars so 0x04D6-0x04E3 holds the b=/s=
; records; v22 shrinks it one more char to 145
; (0x0444-0x04D4, capture cap 0x91) and 0x04D5 is POLL_X.
; Queued +CMT bodies over 145 chars truncate at 145
; (capture path is dormant under mt=1; commands are
; short). DG body-length cap is 0x46 (v20).
; Everything else is identical to v21: +CMT capture
; points (main URC
; classification patch23_urc, drain classification, CMGS
; completion H11 with the restored collect-loop bra and bare
; "CMT:" comparison, CMGS/CMGD OK waits via p16_ok_wait),
; 1-entry queue in bank 4, consumer queue-first activation
; preserving session state 0x2BD, deletion/fingerprint
; bypass on the capture path, CMGL path, duplicate
; suppression, window counters. v11 principle maintained:
; judgment is used only to choose deletion / refire; it
; never blocks the walk. CMGR is NOT adopted.
; State RAM is bank 4 0x0400-0x04FF (stock movlb values
; are {2,3,0xF} only; no direct references to bank 4 in
; stock; stack at 0x0E00). See v20-report.md.
;
; PFLAGS (0x2FD) bits (v8 semantics):
;   0 = REC READ phase (M1), 1 = reply sent & deleted,
;   2 = +CMTI seen (drain), 3 = drain aborted,
;   4 = abnormal read this activation,
;   5 = normal read this activation,
;   6 = 046 consumed a line (result in {0,2,4}),
;   7 = refire requested (consumer tail keeps 0x2BA).
; patch6_045_pre preserves bits 7,1,0 across its clear; the wrap
; clears bits 7,0 at firing entry and bit1 per activation.
;
; P11FLAGS (0x02A8) bits:
;   0 = 045 result nonzero, 1 = reply sent via F056,
;   2 = duplicate suppressed,
;   3 = v23 session-armed (wonw session open; set by
;       patch11_spin on the 0x2BD 1->2 conversion, cleared
;       by patch23_woffw on any woffw close and at boot;
;       bits 4-7 unused). No code writes the whole byte
;       except boot init, so bit3 persists across firings.
        list    p=18f8722

F002    equ     0x0222          ; UART1 ring read (W=char or 0)
F003    equ     0x0262          ; UART1 ring clear (called with BSR=2)
F004    equ     0x0292          ; OK-line wait (W=1 if OK)
F005    equ     0x035E          ; URC line collect + classify
F012    equ     0x0928          ; 25x red blink error signal
F045    equ     0x2C66          ; SMS header capture (stock)
F046    equ     0x2E12          ; SMS body read
F061    equ     0x52A4          ; send RAM string
F076    equ     0x56A8          ; copy ROM string to RAM
F055    equ     0x478A          ; SMS processing (system B)
F056    equ     0x4E40          ; SMS send
F060    equ     0x5264          ; send ROM string
F_TX    equ     0x5224          ; send one char (arg on FSR1 stack)
F_GETSP equ     0x0D68          ; CLVL getter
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
FSR2L   equ     0xFD9
PLUSW1  equ     0xFE3
PREDEC1 equ     0xFE4
PLUSW2  equ     0xFDB           ; FSR2 PLUSW indirect (frame)
PORTA   equ     0xF80
LATA    equ     0xF89
BSR     equ     0xFE0
STATUS  equ     0xFD8
WREG    equ     0xFE8

; patch RAM (bank 2 offsets, used with BSR=2 and banked addressing ",1")
PIDX0   equ     0xF8            ; 0x2F8 index digit 1 (ASCII)
PIDX1   equ     0xF9            ; 0x2F9 index digit 2 (ASCII)
PIDX2   equ     0xFA            ; 0x2FA index digit 3 (ASCII)
PIDXLEN equ     0xFB            ; 0x2FB index length 1-3 / 0xFF invalid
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
P11FLAGS equ    0xA8            ; 0x02A8 v11 flags (see header)
FP_IDXHI equ    0xA9            ; 0x02A9 fingerprint index bits 8-9
PREBOOT equ     0x6000          ; v1: patch_check_reboot
; bank 4 state/diagnostic RAM (offsets, used with BSR=4)
DG_R45  equ     0x00            ; 0x0400 last 045 result
DG_IDX0 equ     0x01            ; 0x0401 captured index digits
DG_IDX1 equ     0x02            ; 0x0402
DG_IDX2 equ     0x03            ; 0x0403
DG_IDXLEN equ   0x04            ; 0x0404 captured index length
DG_CMGD equ     0x05            ; 0x0405 last CMGD F004 result (FF=none)
DG_HDRS equ     0x06            ; 0x0406 drain +CMGL header count
DG_CLASS equ    0x07            ; 0x0407 classification reason code
DG_DUP  equ     0x08            ; 0x0408 duplicate count this firing
RFP_STATE equ   0x09            ; 0x0409 bit7 valid, bit6 CMGD OK seen,
                                ;        bit5 one-time allowance used,
                                ;        bits0-2 escalation attempts
RFP_LEN equ     0x0A            ; 0x040A replied fingerprint (no index):
RFP_B0  equ     0x0B            ; 0x040B body[0..5]
RFP_B1  equ     0x0C            ; 0x040C
RFP_B2  equ     0x0D            ; 0x040D
RFP_B3  equ     0x0E            ; 0x040E
RFP_B4  equ     0x0F            ; 0x040F
RFP_B5  equ     0x10            ; 0x0410
RFP_SLEN equ    0x11            ; 0x0411 sender length
RFP_S0  equ     0x12            ; 0x0412 sender[0..3]
RFP_S1  equ     0x13            ; 0x0413
RFP_S2  equ     0x14            ; 0x0414
RFP_S3  equ     0x15            ; 0x0415
RFP_BACKLOG equ 0x16            ; 0x0416 distinct queued behind at reply
RFP_REPLIES equ 0x17            ; 0x0417 cumulative replies, this fingerprint
CUR_LEN equ     0x18            ; 0x0418 current read fingerprint
CUR_B0  equ     0x19            ; 0x0419 body[0..5]
CUR_B1  equ     0x1A            ; 0x041A
CUR_B2  equ     0x1B            ; 0x041B
CUR_B3  equ     0x1C            ; 0x041C
CUR_B4  equ     0x1D            ; 0x041D
CUR_B5  equ     0x1E            ; 0x041E
CUR_SLEN equ    0x1F            ; 0x041F sender length
CUR_S0  equ     0x20            ; 0x0420 sender[0..3]
CUR_S1  equ     0x21            ; 0x0421
CUR_S2  equ     0x22            ; 0x0422
CUR_S3  equ     0x23            ; 0x0423
PEND_RB equ     0x24            ; 0x0424 bit0 pending reboot (drain),
                                ;        bit1 relaxed capture since
                                ;        boot, bit2 capture-class
                                ;        scratch inside reboot chk
DG_BSR  equ     0x25            ; 0x0425 F056-entry hook BSR save
DG_W    equ     0x26            ; 0x0426 F056-entry hook W save
DG_LEN  equ     0x27            ; 0x0427 F056-entry hook body length
DG_CMTI equ     0x28            ; 0x0428 drain +CMTI count (backlog input)
POLL_L  equ     0x29            ; 0x0429 poll countdown low (ticks)
POLL_H  equ     0x2A            ; 0x042A poll countdown high
POLL_X  equ     0xD5            ; 0x04D5 poll countdown bits16-23
                                ;        (v22: Q_BODY tail byte)
POLL_MAGIC equ  0x2B            ; 0x042B 0xA5 = poll state initialized
DG_A    equ     0x2C            ; 0x042C poll arm count (sat F)
DG_G    equ     0x2D            ; 0x042D gate-defer episodes (sat F,
                                ;        bit7 = defer latch)
DG_L    equ     0x2E            ; 0x042E last listing (0/1/F)
DG_MCAP equ     0x2F            ; 0x042F +CMT captures (sat F)
DG_MOVF equ     0x30            ; 0x0430 +CMT overflow/fail (sat F)
Q_VALID equ     0x31            ; 0x0431 queue entry valid
Q_SLEN  equ     0x32            ; 0x0432 queued sender length
Q_BLEN  equ     0x33            ; 0x0433 queued body length
Q_SND   equ     0x34            ; 0x0434 queued sender[0..15]
Q_BODY  equ     0x44            ; 0x0444 queued body[0..0x90]
                                ;        (145 chars; 0x04D5 is
                                ;        POLL_X, 0x04D6- diagnostics)
DG_DBLEN equ    0xD6            ; 0x04D6 drain EXPECT_BODY line
                                ;        length (FF=none, sat FF)
DG_DB0  equ     0xD7            ; 0x04D7 its first 3 chars raw
DG_DB1  equ     0xD8            ; 0x04D8 (0 beyond line length)
DG_DB2  equ     0xD9            ; 0x04D9
DG_SEQ_CUR0 equ 0xDA            ; 0x04DA current firing 045 seq
DG_SEQ_CUR1 equ 0xDB            ; 0x04DB nibbles [0][1]..[6][7]
DG_SEQ_CUR2 equ 0xDC            ; 0x04DC (even entry = low nibble)
DG_SEQ_CUR3 equ 0xDD            ; 0x04DD
DG_SEQ_CUR_CNT equ 0xDE         ; 0x04DE bits0-3 count 0-8,
                                ;        bit6 send seen, bit7 ovf
DG_SEQ_DSP0 equ 0xDF            ; 0x04DF displayed 045 seq (last
DG_SEQ_DSP1 equ 0xE0            ; 0x04E0 reply firing, committed at
DG_SEQ_DSP2 equ 0xE1            ; 0x04E1 wrap end; DG s= shows this)
DG_SEQ_DSP3 equ 0xE2            ; 0x04E2
DG_SEQ_DSP_CNT equ 0xE3         ; 0x04E3 bits0-3 count, bit7 ovf
CAP_QC  equ     0xE4            ; 0x04E4 capture quote count
MT_ACTIVE equ   0xE5            ; 0x04E5 mt=2 queue walk active
DRAIN_LEN equ   0xE6            ; 0x04E6 drain line length (sat FF)
CAP_CODE equ    0xE7            ; 0x04E7 URC classify code save
CAP_SLEN equ    0xE8            ; 0x04E8 capture sender length
CAP_TMP equ     0xE9            ; 0x04E9 capture scratch / quote seen
CAP_TMP2 equ    0xEA            ; 0x04EA capture body length
CAP_BLANK equ   0xEB            ; 0x04EB capture blank re-reads
CAP_STORE equ   0xEC            ; 0x04EC capture store (1) / discard (0)
CAP_SAVEP equ   0xED            ; 0x04ED saved PRODH (drain)
CAP_I   equ     0xEE            ; 0x04EE capture index
CAP_MODE equ    0xEF            ; 0x04EF capture sender pass mode
CAP_OFF equ     0xF0            ; 0x04F0 queue sender copy offset
WIN_G_ST equ    0xF1            ; 0x04F1 getter-window matcher state
DG_WGET equ     0xF2            ; 0x04F2 getter-window +CMT count
WIN_P_ST equ    0xF3            ; 0x04F3 prompt-window matcher state
DG_WPRM equ     0xF4            ; 0x04F4 prompt-window +CMT count
WIN_L_ST equ    0xF5            ; 0x04F5 045-window matcher state
DG_W045 equ     0xF6            ; 0x04F6 045-window +CMT count
WIN_SCAN_ST equ 0xF7            ; 0x04F7 F003 scan matcher state
DG_WF03 equ     0xF8            ; 0x04F8 F003 ring-residue +CMT count
DG_WOK  equ     0xF9            ; 0x04F9 OK-wait discarded +CMT count
DG_WH11 equ     0xFA            ; 0x04FA H11 mismatch flush count
WIN_CHAR equ    0xFB            ; 0x04FB matcher input char
WIN_SAV_FSR0L equ 0xFC          ; 0x04FC F003 scan FSR0 save
WIN_SAV_FSR0H equ 0xFD          ; 0x04FD
WIN_SAV_BSR equ 0xFE            ; 0x04FE F003 scan BSR save (movff)
WIN_SCAN_CNT equ 0xFF           ; 0x04FF F003 scan remaining count
PLUSW0  equ     0xFEB           ; FSR0 PLUSW indirect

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
        bcf     P11FLAGS, 0, 1          ; 045 outcome unknown yet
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
; patch6_046_wrap: hooks H3 at 0x048A0 (system B) and H3b at 0x0434C
; (system A). v11: reloads the 046 budget (budget separation),
; shoulders function_046 with blank-line re-reads (result 2 with
; a CR/LF-only body re-reads the next line as the body, max 3),
; runs the drain, then classifies the read as NORMAL (PFLAGS
; bit5) or ABNORMAL (bit4) for deletion/refire choice ONLY.
; The body is never neutralized for classification reasons, and
; results 2/4 (and result 5 with a body) return W=0 so the
; walk always runs on a captured body. The sole neutralization
; is duplicate suppression: a body matching the replied
; fingerprint (FP_STATE bit7, reply sent but deletion was
; impossible) is silenced so the reply is not sent twice.
; NORMAL = result in {0, 2 LF-terminated, 4} + valid captured
; index (1-3 digits) + drain ended at OK (bit3=0) + body not
; protocol-like. Result 2 with the budget exhausted is a
; truncated read. BSR preserved for the caller.
; ---------------------------------------------------------------------------
patch6_046_wrap:
        movff   BSR, 0x02FE
        movlb   0x02
        bcf     P11FLAGS, 2, 1          ; duplicate suppressed = 0
        clrf    PRODH, 0                ; blank re-read count
p11w_read:
        movlb   0x02
        setf    P2DB, 1                 ; budget separation: 046 reload
        call    F046, 0                 ; W = result
        movwf   PRODL, 0
        movlb   0x02
        movf    PRODL, 0, 0
        sublw   0x02
        bnz     p11w_done               ; only result 2 can be blank
        movf    PRODH, 0, 0
        sublw   0x03
        bz      p11w_done               ; re-read cap reached
        movlw   0x00                    ; body[0] at 0x0200
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        bz      p11w_blank              ; NUL: empty body
        sublw   0x0D
        bz      p11w_blank              ; CR-only body
        movf    INDF0, 0, 0
        sublw   0x0A
        bnz     p11w_done               ; real short body: keep
p11w_blank:
        incf    PRODH, 1, 0
        bra     p11w_read               ; next line is the body
p11w_done:
        movlb   0x02
        clrf    P056STAT, 1             ; budget-out flag (drain
        movf    P2DB, 0, 1              ; rewrites 0x2DB, capture now)
        bnz     p11w_bok
        incf    P056STAT, 1, 1
p11w_bok:
        movlb   0x02
        movf    PRODL, 0, 0
        movwf   P046RES, 1
        bcf     PFLAGS, 5, 1            ; normal = 0
        bcf     PFLAGS, 4, 1            ; abnormal = 0
        bcf     PFLAGS, 6, 1            ; consumed = 0
        movf    P046RES, 0, 1
        bz      p11w_cons
        sublw   0x02
        bz      p11w_cons
        movf    P046RES, 0, 1
        sublw   0x04
        bnz     p11w_drain
p11w_cons:
        bsf     PFLAGS, 6, 1            ; result in {0,2,4}
p11w_drain:
        call    p6_drain                ; F-A' (BSR=2 in/out)
        movlb   0x02
        ; ---- current fingerprint + duplicate detection ----
        ; v13: fingerprint has no index (body len + body[0..5]
        ; + sender len + sender[0..3]). A matching head is a
        ; distinct queued message while the reply-time backlog
        ; (drain headers + CMTI count) remains, or once ever
        ; (timing-window allowance, cumulative across firings);
        ; cumulative replies per fingerprint are capped at 6.
        ; Beyond that, reappearance proves deletion ineffective
        ; (CMGD OK never resolves the fingerprint) and the body
        ; is suppressed + escalation-deleted.
        call    p13_cur_store           ; CUR_* = this read
        call    p13_rfp_match           ; Z=1: same as last replied
        bnz     p13w_nomatch
        movlb   0x04
        incf    DG_DUP, 1, 1            ; fingerprint reappearance
        movf    RFP_REPLIES, 0, 1
        sublw   0x06                    ; cumulative reply cap 6
        bz      p13w_suppress           ; replies == 6
        bnc     p13w_suppress           ; replies > 6
        movf    RFP_BACKLOG, 0, 1
        bz      p13w_allow1             ; no known distinct queued
        decf    RFP_BACKLOG, 1, 1       ; consume one distinct slot
        incf    RFP_REPLIES, 1, 1
        bra     p11w_class              ; distinct message: walk
p13w_allow1:
        btfsc   RFP_STATE, 5, 1
        bra     p13w_suppress           ; one-time allowance used
        bsf     RFP_STATE, 5, 1         ; consume it (cumulative)
        incf    RFP_REPLIES, 1, 1
        bra     p11w_class              ; timing-window message: walk
p13w_nomatch:
        ; Non-reappearance resolves the replied fingerprint:
        ; a different head message (046 result in {0,2,4})
        ; means the replied message is no longer at the head.
        movlb   0x02
        btfss   PFLAGS, 6, 1            ; result in {0,2,4}?
        bra     p11w_class
        movlb   0x04
        clrf    RFP_STATE, 1            ; resolved by non-reappearance
        clrf    RFP_BACKLOG, 1
        clrf    RFP_REPLIES, 1
        bra     p11w_class
p13w_suppress:
        movlb   0x02
        bsf     P11FLAGS, 2, 1          ; duplicate: silence body
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x0A                    ; LF: hook/walk end silently
        movwf   POSTINC0, 0
        clrf    INDF0, 0                ; NUL guard for strstr scans
        movlw   0x07                    ; class reason: duplicate
        call    p13_set_class
        call    p13_esc_delete          ; escalation delete (capped)
        bra     p11w_abn
p11w_class:
        movlb   0x02
        ; ---- classify (deletion/refire choice only) ----
        movf    P046RES, 0, 1
        sublw   0x05
        bz      p13w_c1                 ; budget out
        btfss   PFLAGS, 6, 1
        bra     p13w_c2                 ; result not in {0,2,4}
        btfsc   PFLAGS, 3, 1
        bra     p13w_c3                 ; drain aborted
        call    p11_check               ; Z=1: captured index valid
        bnz     p13w_c4                 ; index invalid
        movf    P046RES, 0, 1
        sublw   0x02
        bnz     p11w_proto
        movf    P056STAT, 0, 1
        bnz     p13w_c5                 ; result2 + budget out: truncated
p11w_proto:
        call    p8_proto                ; Z=1: protocol-like body
        bz      p13w_c6                 ; protocol-like body
        movlb   0x02
        clrw                            ; class reason 0: normal
        call    p13_set_class
        bsf     PFLAGS, 5, 1            ; NORMAL read
        bra     p11w_wret
p13w_c1:
        movlw   0x01
        bra     p13w_cset
p13w_c2:
        movlw   0x02
        bra     p13w_cset
p13w_c3:
        movlw   0x03
        bra     p13w_cset
p13w_c4:
        movlw   0x04
        bra     p13w_cset
p13w_c5:
        movlw   0x05
        bra     p13w_cset
p13w_c6:
        movlw   0x06
p13w_cset:
        call    p13_set_class
        bra     p11w_abn
p11w_abn:
        movlb   0x02
        bsf     PFLAGS, 4, 1            ; ABNORMAL read (body kept)
p11w_wret:
        ; W for F055: walk runs on any captured body.
        movf    P046RES, 0, 1
        bz      p11w_zero               ; result 0
        sublw   0x02
        bz      p11w_zero               ; result 2: short body walks
        movf    P046RES, 0, 1
        sublw   0x04
        bz      p11w_zero               ; result 4: long prefix walks
        movf    P046RES, 0, 1
        sublw   0x05
        bnz     p11w_res
        movf    P2BB, 0, 1
        bnz     p11w_zero               ; result 5 with body: walks
p11w_res:
        movf    P046RES, 0, 1           ; W = 046 result restored
        bra     p11w_ret
p11w_zero:
        clrw
p11w_ret:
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
        movlb   0x04
        clrf    DG_HDRS, 1              ; header count reset
        clrf    DG_CMTI, 1              ; v13: CMTI count reset
        setf    DG_DBLEN, 1             ; v20: no body line yet (FF)
        clrf    DG_DB0, 1
        clrf    DG_DB1, 1
        clrf    DG_DB2, 1
        movlb   0x02
        clrf    PMIRROR, 1
        clrf    PRODH, 0
        movf    P046RES, 0, 1           ; v7 plan E: result 4 stopped
        sublw   0x04                    ; mid-body-line, so the first
        bnz     p6d_line                ; residual line is body rest:
        bsf     PRODH, 7, 0             ; start in EXPECT_BODY
p6d_line:
        movlb   0x04
        clrf    DRAIN_LEN, 1           ; v16: full-line length
        movlb   0x02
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
        ; v16: extended line store for +CMT header capture
        ; (first 64 chars at 0x0323; DRAIN_LEN saturates FF).
        movlb   0x04
        movf    DRAIN_LEN, 0, 1
        sublw   0x3F
        bnc     p6d_extfull             ; length >= 64: store full
        movf    DRAIN_LEN, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p6d_extfull:
        movf    DRAIN_LEN, 0, 1
        sublw   0xFF
        bz      p6d_extdone
        incf    DRAIN_LEN, 1, 1
p6d_extdone:
        movlb   0x02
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
; +CMGL / +CMTI / +CMT prefixes are honored. Entry BSR=2.
; Clobbers W/FSR0.
p6d_partial:
        ; v16: partial +CMT header: read the rest of the header
        ; line from the stream, then capture header + body.
        movlb   0x04
        movf    DRAIN_LEN, 0, 1
        sublw   0x04
        bc      p6dp_notcmt             ; length < 5: cannot match
        movlb   0x02
        movlw   low str_cmt
        movwf   TBLPTRL, 0
        movlw   high str_cmt
        movwf   TBLPTRH, 0
        movlw   upper str_cmt
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6dp_notcmt
        movf    PRODH, 0, 0
        movlb   0x04
        movwf   CAP_SAVEP, 1           ; caller adds timeout count
        movf    DRAIN_LEN, 0, 1
        sublw   0x40
        bc      p6dp_capoff             ; length < 64: append there
        movlw   0x40
        bra     p6dp_capset
p6dp_capoff:
        movf    DRAIN_LEN, 0, 1
p6dp_capset:
        movwf   CAP_I, 1
        movlb   0x02
        call    p16_hdr_rest           ; W=1: header line complete
        iorlw   0x00
        bz      p6dp_capfail
        call    p16_capture            ; queue header + body
        bsf     PFLAGS, 2, 1           ; backlog seen (as +CMTI)
p6dp_capfail:
        movlb   0x04
        movf    CAP_SAVEP, 0, 1
        movwf   PRODH, 0
        movlb   0x02
        return
p6dp_notcmt:
        movlb   0x02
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
        movlb   0x04
        incf    DG_HDRS, 1, 1           ; +CMGL header seen
        movlb   0x02
        bsf     PRODH, 7, 0             ; header seen -> EXPECT_BODY
        return
p6dp_cmti:
        movlb   0x02
        incf    P2BA, 1, 1
        bsf     PFLAGS, 2, 1
        movlb   0x04
        incf    DG_CMTI, 1, 1           ; v13: backlog input
        movlb   0x02
        return
p6dp_out:
        ; v13: partial line exactly "reboot" (stored prefix,
        ; count 6 or 7-with-CR) -> pending reboot capture.
        call    p13_reboot_chk
        return

; p6d_classify: classify a complete line. Entry BSR=2.
; Returns W=1 if the drain ends (OK/ERROR-class line in EXPECT_HEADER),
; else W=0. Updates PRODH state bit and +CMTI accounting.
p6d_classify:
        ; v16: +CMT first (both states): capture header + body
        ; into the queue; the drain then continues as before.
        movlb   0x04
        movf    DRAIN_LEN, 0, 1
        sublw   0x04
        bc      p6dc_notcmt             ; length < 5: cannot match
        movlb   0x02
        movlw   low str_cmt
        movwf   TBLPTRL, 0
        movlw   high str_cmt
        movwf   TBLPTRH, 0
        movlw   upper str_cmt
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p6dc_notcmt
        movf    PRODH, 0, 0
        movlb   0x04
        movwf   CAP_SAVEP, 1           ; drain state/timeout count
        movlb   0x02
        call    p16_capture
        bsf     PFLAGS, 2, 1           ; backlog seen (as +CMTI)
        movlb   0x04
        movf    CAP_SAVEP, 0, 1
        movwf   PRODH, 0
        movlb   0x02
        retlw   0x00
p6dc_notcmt:
        movlb   0x02
        ; +CMTI next (both states)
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
        movlb   0x04
        incf    DG_CMTI, 1, 1           ; v13: backlog input
        movlb   0x02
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
        movlb   0x04
        incf    DG_HDRS, 1, 1           ; +CMGL header seen
        movlb   0x02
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
        ; v13: EXPECT_HEADER line exactly "reboot" (header
        ; classification failed for the 2nd entry) -> capture.
        call    p13_reboot_chk
        retlw   0x00
p6dc_end:
        retlw   0x01
p6dc_body:
        bcf     PRODH, 7, 0             ; body consumed -> EXPECT_HEADER
        ; v20: record this EXPECT_BODY line for DG b= (full
        ; length + first 3 raw chars; last such line wins).
        ; Display only; PRODH/line buffer untouched.
        movlb   0x04
        movf    DRAIN_LEN, 0, 1
        movwf   DG_DBLEN, 1
        clrf    DG_DB0, 1
        clrf    DG_DB1, 1
        clrf    DG_DB2, 1
        movf    DRAIN_LEN, 0, 1
        bz      p20db_done              ; empty line: chars absent
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0          ; line[0] at 0x0323
        movwf   DG_DB0, 1
        movf    DRAIN_LEN, 0, 1
        sublw   0x01
        bz      p20db_done              ; length 1
        movf    POSTINC0, 0, 0          ; line[1]
        movwf   DG_DB1, 1
        movf    DRAIN_LEN, 0, 1
        sublw   0x02
        bz      p20db_done              ; length 2
        movf    INDF0, 0, 0             ; line[2]
        movwf   DG_DB2, 1
p20db_done:
        movlb   0x02
        ; exact/relaxed "reboot" body line of a 2nd-or-later
        ; listing entry -> pending reboot.
        call    p13_reboot_chk
        retlw   0x00

; p13_reboot_chk: if the stored drain line at 0x0323 starts
; with "reboot", set PEND_RB bit0. Exact form: char count 6,
; or 7 with stored[6]=CR. v20 bounded relaxation: count 7
; with stored[6]!=CR, or count 8, also captures and sets
; the sticky declaration bit1 (DG p= bit1). Count <6 or >8
; never captures. Entry BSR=2, PRODH bits3-0 = char count
; (saturates 15). Clobbers W/FSR0/PRODL/TBLPTR; preserves
; PRODH and BSR (=2 on exit). PEND_RB bit2 is the capture-
; class scratch (1 = relaxed candidate), cleared on exit.
p13_reboot_chk:
        movlb   0x04
        bcf     PEND_RB, 2, 1           ; exact until proven relaxed
        movlb   0x02
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x06
        bz      p13rc_chk               ; count 6: exact candidate
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x07
        bz      p13rc_c7                ; count 7: CR decides class
        movf    PRODH, 0, 0
        andlw   0x0F
        sublw   0x08
        bnz     p13rc_out               ; count <6 or >8: no capture
        bra     p13rc_relaxed           ; count 8: relaxed candidate
p13rc_c7:
        movlw   0x29                    ; stored[6] at 0x0329
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bz      p13rc_chk               ; count 7 + CR: exact
p13rc_relaxed:
        movlb   0x04
        bsf     PEND_RB, 2, 1           ; relaxed candidate
        movlb   0x02
p13rc_chk:
        movlw   low str_reboot
        movwf   TBLPTRL, 0
        movlw   high str_reboot
        movwf   TBLPTRH, 0
        movlw   upper str_reboot
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x06
        call    p6_prefix               ; Z=1: "reboot"
        bnz     p13rc_out
        movlb   0x04
        bsf     PEND_RB, 0, 1           ; pending reboot captured
        btfsc   PEND_RB, 2, 1
        bsf     PEND_RB, 1, 1           ; declare relaxed capture
p13rc_out:
        movlb   0x04
        bcf     PEND_RB, 2, 1           ; scratch cleared on exit
        movlb   0x02
        return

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
; p11_idxnum: numeric captured index (1-3 digits) -> PRODL low,
; PRODH high bits (0-3); invalid capture -> PRODL=0xFE,
; PRODH=0xFF. Entry BSR=2. Clobbers W.
; ---------------------------------------------------------------------------
p11_idxnum:
        movf    PIDXLEN, 0, 1
        bz      p11i_ng
        sublw   0x03
        bnc     p11i_ng                 ; length > 3 (incl. 0xFF)
        movf    PIDX0, 0, 1
        andlw   0x0F
        movwf   PRODL, 0
        clrf    PRODH, 0
        movf    PIDXLEN, 0, 1
        sublw   0x01
        bz      p11i_out
        movf    PRODL, 0, 0
        mullw   0x0A                    ; PRODH:PRODL = d0*10
        movf    PIDX1, 0, 1
        andlw   0x0F
        addwf   PRODL, 1, 0
        movlw   0x00
        addwfc  PRODH, 1, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      p11i_out
        ; 3 digits: value = (d0*10+d1)*10 + d2 (max 999); the
        ; 2-digit value is < 100 so PRODH is 0 here.
        movf    PRODL, 0, 0
        mullw   0x0A                    ; PRODH:PRODL = value*10
        movf    PIDX2, 0, 1
        andlw   0x0F
        addwf   PRODL, 1, 0
        movlw   0x00
        addwfc  PRODH, 1, 0
p11i_out2:
        return
p11i_ng:
        movlw   0xFE
        movwf   PRODL, 0
        movlw   0xFF
        movwf   PRODH, 0
p11i_out:
        return

; ---------------------------------------------------------------------------
; p8_fp_store: store current fingerprint (index in PRODH:PRODL
; on entry via p11_idxnum, length 0x2BB, body[0..2]) and set
; normal-seen. Entry BSR=2. Clobbers W/FSR0.
; ---------------------------------------------------------------------------
p8_fp_store:
        movf    PRODL, 0, 0
        movwf   PSTRIKE, 1
        movf    PRODH, 0, 0
        movwf   FP_IDXHI, 1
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
; (index in PRODH:PRODL on entry) and normal-seen is set.
; Entry BSR=2. Clobbers W/FSR0.
; ---------------------------------------------------------------------------
p8_fp_match:
        btfss   FP_STATE, 4, 1
        bra     p8m_no
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0
        bnz     p8m_no
        movf    FP_IDXHI, 0, 1
        subwf   PRODH, 0, 0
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
; patch6_055_wrap: hook H5 at 0x028B2. v11 judgment per activation:
;  - reply sent & deleted (bit1): clear fingerprint state, next.
;  - reply sent, not deleted (P11FLAGS bit1, index invalid):
;    store replied-fingerprint, reserve refire, phase end.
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
        movlb   0x04
        bcf     PEND_RB, 0, 1           ; pending reset (bit1 sticky)
        clrf    DG_DUP, 1               ; duplicate count reset (per firing)
        clrf    DG_SEQ_CUR_CNT, 1       ; v20: current 045 seq reset
        setf    DG_SEQ_CUR0, 1
        setf    DG_SEQ_CUR1, 1
        setf    DG_SEQ_CUR2, 1
        setf    DG_SEQ_CUR3, 1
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
        bcf     P11FLAGS, 1, 1          ; per-activation send reset
        movlb   0x04
        movf    Q_VALID, 0, 1          ; v16: queued +CMT first
        bz      p8wrap_listing
        movlb   0x02
        call    p16_queue_act          ; mt=2 walk activation
        bra     p8wrap_after
p8wrap_listing:
        movlb   0x02
        call    F055, 0
p8wrap_after:
        movlb   0x02
        call    p13_exec_pending        ; drain-captured reboot
        movlb   0x02
        btfsc   PFLAGS, 1, 1
        bra     p8wrap_sent
        btfsc   P11FLAGS, 1, 1
        bra     p11wrap_sentnd          ; sent but not deleted
        btfsc   PFLAGS, 5, 1
        bra     p8wrap_normal
        btfsc   PFLAGS, 4, 1
        bra     p8wrap_abn
        ; 045-only outcomes (046 did not run): P046RES = 045 result
        movf    P046RES, 0, 1
        sublw   0x04
        bz      p8wrap_abn              ; sender >11: abnormal bucket
        movf    P046RES, 0, 1           ; reload (v8 double-apply fix)
        sublw   0x05
        bz      p8wrap_align            ; budget out: alignment retry
        movf    P046RES, 0, 1
        sublw   0x02
        bz      p8wrap_align            ; other budget shape: retry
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
p11wrap_sentnd:
        movlb   0x02
        ; fingerprint from CUR_* captured before the reply
        ; overwrote the body buffer (v11 stored the reply text).
        ; FP_* (no-reaction two-match) keeps the index as slot
        ; identity; the replied fingerprint RFP_* has no index.
        call    p11_idxnum              ; PRODL/PRODH = index
        movlb   0x02
        movf    PRODL, 0, 0
        movwf   PSTRIKE, 1
        movf    PRODH, 0, 0
        movwf   FP_IDXHI, 1
        movff   0x0418, 0x02A2          ; FP_LEN = CUR_LEN
        movff   0x0419, 0x02A3          ; FP_B0..B2 = CUR_B0..B2
        movff   0x041A, 0x02A4
        movff   0x041B, 0x02A5
        bsf     FP_STATE, 4, 1          ; normal-seen (fp_store equiv)
        movf    FP_STATE, 0, 1
        andlw   0x0F
        addlw   0x01                    ; abnormal total + 1 (bound)
        iorlw   0x90                    ; normal-seen + replied mark
        movwf   FP_STATE, 1
        movf    FP_STATE, 0, 1
        andlw   0x0F
        movwf   ABN_SNAP, 1
        sublw   0x08
        bnc     p11wrap_sndgive         ; bound reached: stop refire
        bsf     PFLAGS, 7, 1            ; refire reserved
        bra     p8wrap_phase
p11wrap_sndgive:
        clrf    FP_STATE, 1
        bra     p8wrap_phase            ; no refire: wait for +CMTI
p8wrap_normal:
        movlb   0x02
        call    p11_idxnum               ; PRODL = index
        call    p8_fp_match
        bnz     p8wrap_store
        call    p11_strict              ; two identical normal reads
        movlb   0x02
        movlw   0xFF
        movwf   PSTRIKE, 1
        clrf    FP_STATE, 1
        bra     p8wrap_next
p8wrap_store:
        movlb   0x02
        call    p11_idxnum
        call    p8_fp_store
        movf    FP_STATE, 0, 1
        andlw   0x10                    ; normal read resets abnormal
        movwf   FP_STATE, 1             ; total (keep normal-seen)
        clrf    ABN_SNAP, 1
        bra     p8wrap_next
p8wrap_abn:
        movlb   0x02
        call    p11_idxnum              ; index (0xFFFE = invalid)
        movf    PSTRIKE, 0, 1
        subwf   PRODL, 0, 0
        bnz     p11wrap_newb
        movf    FP_IDXHI, 0, 1
        subwf   PRODH, 0, 0
        bz      p8wrap_abn2
p11wrap_newb:
        movf    PRODL, 0, 0             ; new index bucket
        movwf   PSTRIKE, 1
        movf    PRODH, 0, 0
        movwf   FP_IDXHI, 1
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
        bnz     p11wrap_purge2
        movf    FP_IDXHI, 0, 1
        sublw   0xFF
        bz      p8wrap_giveup           ; invalid index: cannot delete
p11wrap_purge2:
        call    p11_strict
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
        movlb   0x04
        movf    Q_VALID, 0, 1          ; v16: queue before phase end
        bnz     p8wrap_next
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
        ; abnormal count > 0 or UNREAD phase unfinished or a
        ; queued +CMT is still waiting)
        movlb   0x04
        movf    Q_VALID, 0, 1
        movlb   0x02
        bz      p8wrap_cap2
        bsf     PFLAGS, 7, 1
p8wrap_cap2:
        btfss   PFLAGS, 0, 1
        bsf     PFLAGS, 7, 1
        movf    FP_STATE, 0, 1
        iorlw   0x00
        bz      p8wrap_done
        bsf     PFLAGS, 7, 1
p8wrap_done:
        movlb   0x04
        movf    Q_VALID, 0, 1          ; v16: queue before firing end
        bnz     p8wrap_next
        movlb   0x02
        call    p20_seq_commit          ; v20: publish 045 seq if sent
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
        btfsc   PFLAGS, 7, 1
        bra     p8ct_refire
        movlb   0x04
        movf    Q_VALID, 0, 1          ; v16: queued +CMT refires
        movlb   0x02
        bz      p8ct_clear
p8ct_refire:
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
        movlb   0x04                    ; v22: next poll check ~1 h
        movlw   0x02                    ; 151899 ticks = 0x02515B
        movwf   POLL_X, 1               ; (~1 h at 23.7 ms/tick;
        movlw   0x51                    ;  X,H,L order: no fake zero)
        movwf   POLL_H, 1
        movlw   0x5B
        movwf   POLL_L, 1
        movlw   0xA5
        movwf   POLL_MAGIC, 1
        movlb   0x02
        bcf     0x8F, 3, 0              ; shoulder (SWDTE restore)
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
patch8_cmgd:
        movff   BSR, 0x02FE
        movlb   0x04
        movf    MT_ACTIVE, 0, 1        ; v16: mt=2 queue walk?
        bz      p8cm_listing
        ; mt=2: nothing was stored, so deletion is bypassed.
        ; Mark sent-and-done so the wrap does not refire for a
        ; deletion that can never happen; DG c=F (no CMGD).
        movlb   0x02
        bsf     P11FLAGS, 1, 1          ; a reply went out via 056
        call    p13_rfp_store          ; replied fingerprint = CUR_*
        bsf     PFLAGS, 1, 1           ; sent and done (no storage)
        movlb   0x04
        movlw   0xFF
        movwf   DG_CMGD, 1             ; no deletion attempted
        movlb   0x02
        bra     p8cm_out
p8cm_listing:
        movlb   0x02
        bsf     P11FLAGS, 1, 1          ; a reply went out via 056
        call    p13_rfp_store           ; replied fingerprint = CUR_*
        call    p11_check               ; Z=1: captured index valid
        bnz     p13cm_invalid
        call    p11_delete              ; W = F004 result
        movlb   0x04
        movwf   DG_CMGD, 1              ; record CMGD result
        movlb   0x02
        sublw   0x01
        bnz     p8cm_out                ; delete failed: bit1 stays 0,
                                        ; wrap routes to sentnd+refire
        bsf     PFLAGS, 1, 1            ; sent and deleted (verified)
        movlb   0x04
        bsf     RFP_STATE, 6, 1         ; CMGD OK seen (not resolution)
        movlb   0x02
        bra     p8cm_out
p13cm_invalid:
        movlb   0x04
        movlw   0xFF
        movwf   DG_CMGD, 1              ; no deletion attempted
        movlb   0x02
p8cm_out:
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch8_f056_fix: hook at 0x4FB2 (function_056 completion
; mismatch path; replaces call F012 + call F003 + bra collect).
; If the collected line is a +CMT header, captures it
; (header rest + body) into the queue and resumes collection
; with a fresh budget. Otherwise shoulders F012 + F003,
; resets the collection index local[1]=0, and returns; the
; caller then branches to the '+' wait at 0x4EE2, so a +CMTI
; arriving before +CMGS no longer wedges the buffer head.
; v18 alignment fix (full-review-2026-12-21.md 3.3): the
; stock '+' search consumes the '+', so the 5 collected
; chars at 0x0323 are "CMT: " (or "CMT:x" without the
; space), never "+CMT:". v16/v17 compared "+CMT:" and the
; capture branch was unreachable. v18 compares "CMT:"
; (4 chars; "+CMTI" collects as "CMTI:" and still
; mismatches at the 4th char), shifts the 5 collected
; chars right by one, restores '+' at [0x0323], and enters
; the existing capture path with CAP_I=6 exactly as the
; other capture points present the header. Mismatch
; flushes are counted in DG_WH11 (DG w= last digit).
; ---------------------------------------------------------------------------
patch8_f056_fix:
        movff   BSR, 0x02FE
        movlb   0x02
        movlw   low str_cmt_bare
        movwf   TBLPTRL, 0
        movlw   high str_cmt_bare
        movwf   TBLPTRH, 0
        movlw   upper str_cmt_bare
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bnz     p8fx_flush
        ; shift collected "CMT: " right by one, restore '+':
        ; [0x328]=[0x327] ... [0x324]=[0x323], [0x323]='+'
        movlb   0x03
        movf    0x27, 0, 1             ; [0x327]
        movwf   0x28, 1                ; [0x328]
        movf    0x26, 0, 1
        movwf   0x27, 1
        movf    0x25, 0, 1
        movwf   0x26, 1
        movf    0x24, 0, 1
        movwf   0x25, 1
        movf    0x23, 0, 1
        movwf   0x24, 1
        movlw   0x2B                   ; '+'
        movwf   0x23, 1
        movlb   0x04
        movlw   0x06
        movwf   CAP_I, 1               ; collected "+CMT: " length
        movlb   0x02
        call    p16_hdr_rest
        iorlw   0x00
        bz      p8fx_resume             ; header incomplete: counted
        call    p16_capture
p8fx_resume:
        movlb   0x02
        setf    P2DB, 1                ; fresh +CMGS wait budget
        movlw   0x01
        clrf    0xDB, 0                 ; PLUSW1[1] = collection index
        movff   0x02FE, BSR
        return
p8fx_flush:
        movlb   0x04
        movf    DG_WH11, 0, 1          ; H11 mismatch flush count
        sublw   0x0F
        bz      p8fx_flush2
        incf    DG_WH11, 1, 1
p8fx_flush2:
        movlb   0x02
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
        clrf    P11FLAGS, 1
        clrf    FP_IDXHI, 1
        movlw   0x00                    ; clear bank4 state 0x0400-0x04FF
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        clrf    PRODL, 0               ; 0 = 256 iterations
p13boot_clr:
        clrf    POSTINC0, 0
        decfsz  PRODL, 1, 0
        bra     p13boot_clr
        movlb   0x04
        movlw   0xFF
        movwf   DG_CMGD, 1              ; no CMGD yet
        movlw   0x0F
        movwf   DG_L, 1                ; no listing yet (l=F)
        setf    DG_DBLEN, 1             ; v20: no drain body line yet
        movlw   0x02                    ; 151899 ticks = 0x02515B
        movwf   POLL_X, 1               ; (~1 h at 23.7 ms/tick;
        movlw   0x51                    ;  X,H,L order: no fake zero)
        movwf   POLL_H, 1
        movlw   0x5B
        movwf   POLL_L, 1
        movlw   0xA5
        movwf   POLL_MAGIC, 1           ; poll state initialized
        movlb   0x02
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
; only). v16: OK wait is p16_ok_wait so a +CMT between +CMGS
; and OK is captured. Records send confirmation, and
; preserves W (used at 0x04FAC) and BSR.
; ---------------------------------------------------------------------------
patch6_cmgs_ok:
        movff   BSR, 0x02FE
        movlb   0x02
        call    p16_ok_wait            ; v16: OK wait with +CMT capture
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
; patch11_spin: hook at 0x47AC (F055 front-section entry label_840;
; caller branches to 0x486A after the call). Session state
; 0x2BD==1 is converted to 2 with the session budget cleared, so
; the +CMTI front wait (whose triggering line F003 already wiped)
; never spins. patch11_045call then restores 0x2BD=1 when a
; message was captured, or closes the session RAM (0x2BD=0) on
; an empty listing; EEPROM write mode is untouched either way,
; so the 2nd pass never clears write mode. v23: the conversion
; also sets P11FLAGS bit3 (session-armed), because 0x2BD==1 is
; only ever produced by a successful wonw (stock W handler
; 0x4C04/0x4C06, restored by patch11_045call on capture during
; the session); patch23_woffw uses it to restore the report
; after a later woffw. Exit BSR=2.
; ---------------------------------------------------------------------------
patch11_spin:
        movlb   0x02
        decf    0xBD, 0, 1              ; 0x2BD == 1?
        bnz     p11spin_out
        movlw   0x02
        movwf   0xBD, 1
        bsf     P11FLAGS, 3, 1          ; v23: session-armed
        clrf    0xEC, 1                 ; session budget clear
        clrf    0xED, 1
p11spin_out:
        return

; ---------------------------------------------------------------------------
; patch23_woffw: hook at 0x4C14 in the stock W handler
; (0x4BCE), replacing its 6-byte session test
; (movlb 2 / movf 0x2BD,W / bnz 0x4C46) in the branch where
; the W suffix parsed as OFF, EEPROM write mode 0xD0 has
; just been written 0, and the getter returned 0. The hook
; site is call patch23_woffw + bra 0x4C1A; this routine
; never returns: it POPs the hook return address and
; tail-jumps to the stock target, so the F055 frame
; (FSR1/FSR2) and hardware stack depth are exactly as
; stock. W/Z/BSR at each target match the stock test:
;   0x2BD!=0: clear session-armed, goto 0x4C46 (exact
;     stock close; concatenated wonw..woffw in one body,
;     or woffw captured during the session internal pass).
;   0x2BD=0, session-armed: emulate the stock 0x2BD=1
;     close at 0x4C4C-0x4C62 (frame[2]=2 via PLUSW2,
;     0x2BD=2, session budget cleared), clear armed, goto
;     send phase 0x4D4E; the stock gate 0x4DF6/0x4DF8
;     then calls report generation 0x39BC (0x4DFA) and
;     clears EEPROM 0xD0 and 0x2BD. This is the wonw ->
;     settings -> woffw separate-SMS form (and a
;     concatenated settings..woffw body after an earlier
;     wonw), which v11-v22 answered "Write mode is OFF".
;   0x2BD=0, not armed: goto 0x4C1A (stock "Write mode
;     is OFF" text; woffw with no preceding wonw).
; FSR0/FSR1/FSR2/TBLPTR untouched; PRODL=2 only on the
; report path, as stock sets it at 0x4C4C.
; ---------------------------------------------------------------------------
patch23_woffw:
        movlb   0x02
        movf    0xBD, 0, 1              ; stock test: 0x2BD
        bnz     p23w_stock              ; nonzero: stock close
        btfss   P11FLAGS, 3, 1          ; session-armed?
        bra     p23w_off                ; no: OFF text (stock)
        bcf     P11FLAGS, 3, 1          ; armed consumed
        movlw   0x02                    ; frame[2] = 2 (report)
        movwf   PRODL, 0
        movlw   0x02
        movff   PRODL, PLUSW2
        movlw   0x02
        movwf   0xBD, 1                 ; 0x2BD = 2 (report gate)
        clrf    0xEC, 1                 ; session budget clear
        clrf    0xED, 1
        pop                             ; drop hook return addr
        goto    0x4D4E                  ; stock send phase
p23w_stock:
        bcf     P11FLAGS, 3, 1          ; session closing (stock)
        pop
        goto    0x4C46                  ; stock 0x2BD!=0 close
p23w_off:
        pop
        goto    0x4C1A                  ; stock OFF text copy

; ---------------------------------------------------------------------------
; patch11_045call: hook at 0x487E (F055's call function_045).
; Shoulders the stock header capture, records the result in
; P046RES for the wrap (045-only outcomes), sets P11FLAGS bit0
; on a nonzero result, and settles the session state converted
; by patch11_spin: captured (result 0) -> 0x2BD=1 restored;
; empty/budget/sender-too-long -> 0x2BD=0, so F055 exits before
; the send phase and EEPROM write mode is preserved (v23:
; P11FLAGS bit3 session-armed is deliberately kept, so a
; later woffw still returns the settings report).
; W = 045 result, BSR preserved.
; ---------------------------------------------------------------------------
patch11_045call:
        movff   BSR, 0x02FE
        call    F045, 0                 ; W = result
        movwf   PRODL, 0
        movlb   0x02
        movf    PRODL, 0, 0
        movwf   P046RES, 1
        movlb   0x04                    ; diagnostic record
        movf    PRODL, 0, 0
        movwf   DG_R45, 1
        movlb   0x02
        movff   0x02F8, 0x0401          ; DG_IDX0..2 = PIDX0..2
        movff   0x02F9, 0x0402
        movff   0x02FA, 0x0403
        movff   0x02FB, 0x0404          ; DG_IDXLEN = PIDXLEN
        call    p20_seq_rec             ; v20: record 045 result/phase
        ; v16: DG l= last listing result; a listing capture
        ; takes over deletion, so MT_ACTIVE ends here.
        movf    PRODL, 0, 0
        bz      p16c_hdr
        sublw   0x01
        bnz     p16c_ldone
        movlb   0x04
        clrf    DG_L, 1                ; empty listing: l=0
        movlb   0x02
        bra     p16c_ldone
p16c_hdr:
        movlb   0x04
        movlw   0x01
        movwf   DG_L, 1                ; header captured: l=1
        clrf    MT_ACTIVE, 1
        movlb   0x02
p16c_ldone:
        ; v13: empty REC READ listing = final sweep found
        ; nothing, so the replied fingerprint did not reappear:
        ; resolve it. (Empty UNREAD does not resolve; the REC
        ; READ sweep still follows.)
        movf    PRODL, 0, 0
        sublw   0x01
        bnz     p13c_nores
        btfss   PFLAGS, 0, 1            ; REC READ phase?
        bra     p13c_nores
        movlb   0x04
        clrf    RFP_STATE, 1            ; resolved by non-reappearance
        clrf    RFP_BACKLOG, 1
        clrf    RFP_REPLIES, 1
        movlb   0x02
p13c_nores:
        bcf     P11FLAGS, 0, 1
        movf    PRODL, 0, 0
        bz      p11c_sess
        bsf     P11FLAGS, 0, 1          ; 045 result nonzero
p11c_sess:
        movf    0xBD, 0, 1              ; 0x2BD == 2?
        sublw   0x02
        bnz     p11c_out
        movf    PRODL, 0, 0
        bnz     p11c_close
        movlw   0x01                    ; captured: session continues
        movwf   0xBD, 1
        bra     p11c_out
p11c_close:
        clrf    0xBD, 1                 ; empty: close session RAM
p11c_out:
        movf    PRODL, 0, 0             ; W = 045 result
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; patch11_idx_char: hook H2 at 0x02D5C (the call function_002
; inside function_045's header remainder scan). Shoulders the
; char fetch, mirrors quote counting: digits before the first
; quote are the +CMGL index, accumulated as ASCII into
; PIDX0..PIDX2 (max 3 digits; a 4th digit invalidates the
; capture, which only disables deletion, never the walk).
; Returns W = fetched char, BSR preserved. PRODL/FSR0 scratch
; (stock loop re-sets FSR0 before use, writes PRODL before read).
; ---------------------------------------------------------------------------
patch11_idx_char:
        movff   BSR, 0x02FE
        call    F002, 0                 ; shoulder: W = char
        movlb   0x02
        movwf   PRODL, 0                ; stash char
        movlw   0x22                    ; '"'
        subwf   PRODL, 0, 0
        bz      p11q_quote
        movf    PMIRROR, 0, 1
        bnz     p11q_out                ; past first quote: not index
        movf    PIDXLEN, 0, 1
        sublw   0xFF
        bz      p11q_out                ; capture already invalidated
        movf    PRODL, 0, 0
        sublw   0x39                    ; '9'
        bnc     p11q_out                ; char > '9'
        movf    PRODL, 0, 0
        sublw   0x2F                    ; '0'-1
        bc      p11q_out                ; char < '0'
        movf    PIDXLEN, 0, 1
        sublw   0x03
        bz      p11q_many               ; 4th digit: give up capture
        movf    PIDXLEN, 0, 1           ; FSR0 = 0x2F8 + len
        addlw   0xF8
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    PIDXLEN, 1, 1
        bra     p11q_out
p11q_many:
        movlw   0xFF
        movwf   PIDXLEN, 1
        bra     p11q_out
p11q_quote:
        incf    PMIRROR, 1, 1
p11q_out:
        movf    PRODL, 0, 0             ; W = char
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; p11_check: validate the captured index (1-3 ASCII digits).
; Entry BSR=2. Returns Z=1 if valid. Clobbers W/FSR0.
; ---------------------------------------------------------------------------
p11_check:
        movf    PIDXLEN, 0, 1
        bz      p11k_ng
        sublw   0x03
        bnc     p11k_ng                 ; length > 3 (incl. 0xFF)
        movlw   0xF8
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
p11k_loop:
        movf    INDF0, 0, 0
        sublw   0x39
        bnc     p11k_ng                 ; char > '9'
        movf    INDF0, 0, 0
        sublw   0x2F
        bc      p11k_ng                 ; char < '0'
        incf    FSR0L, 1, 0
        movlw   0xF8
        subwf   FSR0L, 0, 0            ; W = digits checked
        subwf   PIDXLEN, 0, 1           ; W = len - checked
        bnz     p11k_loop
        iorlw   0x00                    ; Z=1: valid
        return
p11k_ng:
        iorlw   0x01                    ; Z=0
        return

; ---------------------------------------------------------------------------
; p11_delete: send AT+CMGD=<captured index> (1-3 digits) and
; drain the response as function_039 does. Entry BSR=2, index
; already valid. Command built in RAM 0x0323. W = F004 result.
; ---------------------------------------------------------------------------
p11_delete:
        movlw   low str_cmgd_eq
        movwf   0x000, 0
        movlw   high str_cmgd_eq
        movwf   0x001, 0
        movlw   upper str_cmgd_eq
        movwf   0x002, 0
        movff   0x000, POSTINC1
        movff   0x001, POSTINC1
        movff   0x002, POSTINC1
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F076, 0                 ; "AT+CMGD=" -> 0x0323
        movlw   0x05
        subwf   FSR1L, 1, 0
        movlw   0x2B                    ; append digits at 0x032B..
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PIDX0, 0, 1
        movwf   POSTINC0, 0
        movf    PIDXLEN, 0, 1
        sublw   0x01
        bz      p11d_cr
        movf    PIDX1, 0, 1
        movwf   POSTINC0, 0
        movf    PIDXLEN, 0, 1
        sublw   0x02
        bz      p11d_cr
        movf    PIDX2, 0, 1
        movwf   POSTINC0, 0
p11d_cr:
        movlw   0x0D
        movwf   POSTINC0, 0
        clrf    INDF0, 0
        movlw   0x23
        movwf   POSTINC1, 0
        movlw   0x03
        movwf   POSTINC1, 0
        call    F061, 0                 ; send command line
        movf    POSTDEC1, 1, 0
        movf    POSTDEC1, 1, 0
        movlb   0x02
        call    p16_ok_wait            ; v16: OK wait, +CMT capture
        return

; ---------------------------------------------------------------------------
p11_strict:
        movff   BSR, 0x02FE
        movlb   0x02
        call    p11_check
        bnz     p13s_invalid
        call    p11_delete              ; W = F004 result
        movlb   0x04
        movwf   DG_CMGD, 1              ; record CMGD result
        movlb   0x02
        sublw   0x01
        bnz     p11s_out
        movlb   0x04
        bsf     RFP_STATE, 6, 1         ; CMGD OK seen; v13: replied
        movlb   0x02                    ; fingerprint resolves only by
        bra     p11s_out                ; non-reappearance, not CMGD OK
p13s_invalid:
        movlb   0x04
        movlw   0xFF
        movwf   DG_CMGD, 1
        movlb   0x02
p11s_out:
        movff   0x02FE, BSR
        return

; ---------------------------------------------------------------------------
; v13 routines. Entry BSR=2 unless noted; exit BSR=2.
; ---------------------------------------------------------------------------
; p13_set_class: W = classification reason -> DG_CLASS.
p13_set_class:
        movlb   0x04
        movwf   DG_CLASS, 1
        movlb   0x02
        return

; p13_cur_store: CUR_* = current read fingerprint: body length
; 0x2BB, body[0..5] (zero-filled past the body length), sender
; length 0x2BC, sender[0..3] (zero-filled past the sender
; length). No captured index. Entry/exit BSR=2.
; Clobbers W/FSR0/PROD.
p13_cur_store:
        movlb   0x02
        movf    P2BB, 0, 1
        movlb   0x04
        movwf   CUR_LEN, 1
        movlb   0x02
        movf    P2BC, 0, 1
        movlb   0x04
        movwf   CUR_SLEN, 1
        clrf    PRODL, 0                ; body index i = 0..5
p13cs_bloop:
        movf    PRODL, 0, 0
        subwf   CUR_LEN, 0, 1           ; W = CUR_LEN - i
        bz      p13cs_bzero             ; i == length: zero-fill
        bnc     p13cs_bzero             ; i > length: zero-fill
        movf    PRODL, 0, 0
        movwf   FSR0L, 0                ; source 0x0200+i
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODH, 0
        bra     p13cs_bstore
p13cs_bzero:
        clrf    PRODH, 0
p13cs_bstore:
        movf    PRODL, 0, 0
        addlw   0x19                    ; dest 0x0419+i (CUR_B0+i)
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        movwf   INDF0, 0
        incf    PRODL, 1, 0
        movf    PRODL, 0, 0
        sublw   0x06
        bnz     p13cs_bloop
        clrf    PRODL, 0                ; sender index i = 0..3
p13cs_sloop:
        movf    PRODL, 0, 0
        subwf   CUR_SLEN, 0, 1          ; W = CUR_SLEN - i
        bz      p13cs_szero
        bnc     p13cs_szero
        movf    PRODL, 0, 0
        addlw   0xAA                    ; source 0x02AA+i
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODH, 0
        bra     p13cs_sstore
p13cs_szero:
        clrf    PRODH, 0
p13cs_sstore:
        movf    PRODL, 0, 0
        addlw   0x20                    ; dest 0x0420+i (CUR_S0+i)
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    PRODH, 0, 0
        movwf   INDF0, 0
        incf    PRODL, 1, 0
        movf    PRODL, 0, 0
        sublw   0x04
        bnz     p13cs_sloop
        movlb   0x02
        return

; p13_rfp_store: RFP_* = CUR_* on reply send. A new fingerprint
; resets state (valid, attempts 0, allowance unused), replies
; = 1, and backlog = drain headers + CMTI count (distinct
; messages known queued behind this one). The same fingerprint
; (group re-send, allowed distinct message) preserves state,
; cumulative replies, and the remaining backlog.
; Entry/exit BSR=2. Clobbers W/FSR0/PROD.
p13_rfp_store:
        call    p13_rfp_match           ; Z=1: same fingerprint valid
        bz      p13rs_copy              ; preserve state/replies/backlog
        movlb   0x04
        movlw   0x80
        movwf   RFP_STATE, 1
        movlw   0x01
        movwf   RFP_REPLIES, 1
        movf    DG_HDRS, 0, 1
        addwf   DG_CMTI, 0, 1           ; W = headers + CMTI count
        movwf   RFP_BACKLOG, 1
        movf    Q_VALID, 0, 1          ; v16: queued +CMT behind
        bz      p13rs_noq
        incf    RFP_BACKLOG, 1, 1
p13rs_noq:
p13rs_copy:
        movlb   0x04
        clrf    PRODL, 0                ; copy CUR 0x0418.. -> RFP 0x040A..
p13rs_loop:
        movf    PRODL, 0, 0
        addlw   0x18
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODH, 0
        movf    PRODL, 0, 0
        addlw   0x0A
        movwf   FSR0L, 0                ; FSR0H still 0x04
        movf    PRODH, 0, 0
        movwf   INDF0, 0
        incf    PRODL, 1, 0
        movf    PRODL, 0, 0
        sublw   0x0C                    ; 12 fingerprint bytes
        bnz     p13rs_loop
        movlb   0x02
        return

; p13_rfp_match: Z=1 if RFP valid and CUR_* == RFP_* (12 bytes:
; body len + body[0..5] + sender len + sender[0..3]; no index).
; Entry BSR=2, exit BSR=2. Clobbers W/FSR0/PROD.
p13_rfp_match:
        movlb   0x04
        btfss   RFP_STATE, 7, 1
        bra     p13m_no
        clrf    PRODL, 0
p13m_loop:
        movf    PRODL, 0, 0
        addlw   0x0A                    ; RFP byte 0x040A+i
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODH, 0
        movf    PRODL, 0, 0
        addlw   0x18                    ; CUR byte 0x0418+i
        movwf   FSR0L, 0                ; FSR0H still 0x04
        movf    INDF0, 0, 0
        subwf   PRODH, 0, 0             ; W = RFP - CUR
        bnz     p13m_no
        incf    PRODL, 1, 0
        movf    PRODL, 0, 0
        sublw   0x0C
        bnz     p13m_loop
        movlb   0x02
        iorlw   0x00                    ; Z=1
        return
p13m_no:
        movlb   0x02
        iorlw   0x01                    ; Z=0
        return

; p13_esc_delete: escalation deletion of the duplicate message.
; Attempts capped at 3 per replied fingerprint (cumulative);
; index must be valid. CMGD OK does NOT resolve the replied
; fingerprint in v13; only non-reappearance does.
p13_esc_delete:
        movlb   0x04
        movf    RFP_STATE, 0, 1
        andlw   0x07
        sublw   0x03
        bnc     p13e_out                ; attempts >= 3: bounded
        incf    RFP_STATE, 1, 1         ; attempts++ (low bits only;
                                        ; valid/confirmed/allowance bits
                                        ; kept; cap check excludes carry)
        movlb   0x02
        call    p11_check
        bnz     p13e_out
        call    p11_delete              ; W = F004 result
        movlb   0x04
        movwf   DG_CMGD, 1
        movlb   0x02
        sublw   0x01
        bnz     p13e_out
        movlb   0x04
        bsf     RFP_STATE, 6, 1         ; CMGD OK seen; v13: NOT resolved
        movlb   0x02                    ; (reappearance outranks CMGD OK)
        return
p13e_out:
        movlb   0x02
        return

; p13_exec_pending: if the drain captured a pending reboot,
; synthesize body "reboot" and run the v1 reboot check (sends
; "start reboot" to the current sender buffer, saves it, and
; RESETs on match). Returns only if no pending reboot.
p13_exec_pending:
        movlb   0x04
        btfss   PEND_RB, 0, 1           ; pending? (bit1 = declaration)
        bra     p13x_out
        bcf     PEND_RB, 0, 1           ; consume pending, keep bit1
        movlb   0x02
        movlw   0x00
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   0x72                    ; 'r'
        movwf   POSTINC0, 0
        movlw   0x65                    ; 'e'
        movwf   POSTINC0, 0
        movlw   0x62                    ; 'b'
        movwf   POSTINC0, 0
        movlw   0x6F                    ; 'o'
        movwf   POSTINC0, 0
        movlw   0x6F                    ; 'o'
        movwf   POSTINC0, 0
        movlw   0x74                    ; 't'
        movwf   POSTINC0, 0
        clrf    INDF0, 0
        call    PREBOOT, 0              ; RESETs on match
p13x_out:
        movlb   0x02
        return

; ---------------------------------------------------------------------------
; patch23_f056_entry: hook at 0x4E40 (F056 entry, the confluence
; of all SMS send paths; replaces movff FSR2L,POSTINC1, which
; is shouldered first). Appends to the reply body at 0x0200:
;   GAIN report (len <= 0x46):
;     "\nDG r=<045> i=<index|-> c=<prev CMGD> h=<drain headers>
;      t=<drain +CMTI> k=<class> d=<dup> p=<pending> q=<backlog>
;      n=<replies> a=<poll arms> g=<gate defers> l=<listing>
;      m=<+CMT captures><overflow/fail> w=<window counters GPLOFH>
;      b=<drain body len+first3> s=<045 seq, last reply firing> V23"
;   any other body, or GAIN over the DG cap: " DG! V23"
;     (self-report mark: hook reached, DG condition missed)
; Idempotent: a body already ending " V23" is left unchanged
; (0x39BC may call F056 twice on the same body). Empty bodies
; and bodies over 0xA1 chars (no room before the sender buffer
; at 0x02AA) are left unchanged. BSR and W preserved (saved in
; bank 4, not PBSR, because the reboot-send wrapper holds its
; BSR save in PBSR across its F056 call). FSR0/TBLPTR/PROD are
; clobbered; F056 itself clobbers them before any use.
; ---------------------------------------------------------------------------
patch23_f056_entry:
        movff   BSR, 0x0425             ; DG_BSR (full address)
        movlb   0x04
        movwf   DG_W, 1                 ; save W
        bsf     DG_SEQ_CUR_CNT, 6, 1    ; v20: send seen this firing
        movff   FSR2L, POSTINC1         ; shoulder F056 frame push
        movlw   0x00                    ; scan body length (cap 0xAA:
        movwf   FSR0L, 0                ; sender buffer starts 0x02AA)
        movlw   0x02
        movwf   FSR0H, 0
        clrf    DG_LEN, 1
p13p_scan:
        movf    INDF0, 0, 0
        bz      p13p_found              ; NUL: DG_LEN = body length
        incf    FSR0L, 1, 0
        incf    DG_LEN, 1, 1
        movf    DG_LEN, 0, 1
        sublw   0xAA
        bnz     p13p_scan
        bra     p13p_out                ; no NUL in buffer: leave alone
p13p_found:
        movf    DG_LEN, 0, 1
        bz      p13p_out                ; empty body: leave alone
        sublw   0x03
        bc      p13p_gain               ; length <= 3: no suffix check
        movf    DG_LEN, 0, 1            ; suffix check " V23" at
        addlw   0xFC                    ; body[len-4 .. len-1]
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x20                    ; ' '
        bnz     p13p_gain
        movf    POSTINC0, 0, 0
        sublw   0x56                    ; 'V'
        bnz     p13p_gain
        movf    POSTINC0, 0, 0
        sublw   0x32                    ; '2'
        bnz     p13p_gain
        movf    INDF0, 0, 0
        sublw   0x33                    ; '3'
        bz      p13p_out                ; already marked: idempotent
p13p_gain:
        movf    DG_LEN, 0, 1
        sublw   0x03
        bc      p13p_bang               ; length <= 3: not GAIN
        movlw   0x00                    ; body must start "GAIN"
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x47                    ; 'G'
        bnz     p13p_bang
        movf    POSTINC0, 0, 0
        sublw   0x41                    ; 'A'
        bnz     p13p_bang
        movf    POSTINC0, 0, 0
        sublw   0x49                    ; 'I'
        bnz     p13p_bang
        movf    INDF0, 0, 0
        sublw   0x4E                    ; 'N'
        bnz     p13p_bang
        movf    DG_LEN, 0, 1
        sublw   0x46                    ; DG append cap (room to 0x02AA)
        bnc     p13p_bang               ; length > 0x46: self-report
        movf    DG_LEN, 0, 1            ; FSR0 = NUL position
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        bra     p13p_append
p13p_bang:
        movf    DG_LEN, 0, 1
        sublw   0xA1                    ; " DG! V23" (8) + NUL must fit
        bnc     p13p_out                ; length > 0xA1: leave alone
        movf    DG_LEN, 0, 1            ; FSR0 = NUL position
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movlw   low str_dg_bang
        movwf   TBLPTRL, 0
        movlw   high str_dg_bang
        movwf   TBLPTRH, 0
        movlw   upper str_dg_bang
        movwf   TBLPTRU, 0
        call    p13_app_str
        clrf    INDF0, 0                ; NUL terminate
p13p_out:
        movlb   0x04
        movf    DG_W, 0, 1              ; restore W
        movff   0x0425, BSR             ; restore BSR
        return
p13p_append:
        movlw   low str_dg_r
        movwf   TBLPTRL, 0
        movlw   high str_dg_r
        movwf   TBLPTRH, 0
        movlw   upper str_dg_r
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_R45, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_i
        movwf   TBLPTRL, 0
        movlw   high str_dg_i
        movwf   TBLPTRH, 0
        movlw   upper str_dg_i
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_IDXLEN, 0, 1
        movlb   0x02
        bz      p13p_noidx
        sublw   0x03
        bnc     p13p_noidx              ; length > 3 (incl. 0xFF)
        movlb   0x04
        movf    DG_IDX0, 0, 1
        movlb   0x02
        movwf   POSTINC0, 0
        movlb   0x04
        movf    DG_IDXLEN, 0, 1
        movlb   0x02
        sublw   0x01
        bz      p13p_idxdone
        movlb   0x04
        movf    DG_IDX1, 0, 1
        movlb   0x02
        movwf   POSTINC0, 0
        movlb   0x04
        movf    DG_IDXLEN, 0, 1
        movlb   0x02
        sublw   0x02
        bz      p13p_idxdone
        movlb   0x04
        movf    DG_IDX2, 0, 1
        movlb   0x02
        movwf   POSTINC0, 0
        bra     p13p_idxdone
p13p_noidx:
        movlw   0x2D                    ; '-'
        movwf   POSTINC0, 0
p13p_idxdone:
        movlw   low str_dg_c
        movwf   TBLPTRL, 0
        movlw   high str_dg_c
        movwf   TBLPTRH, 0
        movlw   upper str_dg_c
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_CMGD, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_h
        movwf   TBLPTRL, 0
        movlw   high str_dg_h
        movwf   TBLPTRH, 0
        movlw   upper str_dg_h
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        swapf   DG_HDRS, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_HDRS, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_t
        movwf   TBLPTRL, 0
        movlw   high str_dg_t
        movwf   TBLPTRH, 0
        movlw   upper str_dg_t
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_CMTI, 0, 1           ; v14: drain +CMTI count
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_k
        movwf   TBLPTRL, 0
        movlw   high str_dg_k
        movwf   TBLPTRH, 0
        movlw   upper str_dg_k
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_CLASS, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_d
        movwf   TBLPTRL, 0
        movlw   high str_dg_d
        movwf   TBLPTRH, 0
        movlw   upper str_dg_d
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_DUP, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_p
        movwf   TBLPTRL, 0
        movlw   high str_dg_p
        movwf   TBLPTRH, 0
        movlw   upper str_dg_p
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    PEND_RB, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_q
        movwf   TBLPTRL, 0
        movlw   high str_dg_q
        movwf   TBLPTRH, 0
        movlw   upper str_dg_q
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    RFP_BACKLOG, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_n
        movwf   TBLPTRL, 0
        movlw   high str_dg_n
        movwf   TBLPTRH, 0
        movlw   upper str_dg_n
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    RFP_REPLIES, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_a
        movwf   TBLPTRL, 0
        movlw   high str_dg_a
        movwf   TBLPTRH, 0
        movlw   upper str_dg_a
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_A, 0, 1             ; v16: poll arm count
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_g
        movwf   TBLPTRL, 0
        movlw   high str_dg_g
        movwf   TBLPTRH, 0
        movlw   upper str_dg_g
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_G, 0, 1             ; v16: gate-defer episodes
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_l
        movwf   TBLPTRL, 0
        movlw   high str_dg_l
        movwf   TBLPTRH, 0
        movlw   upper str_dg_l
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_L, 0, 1             ; v16: last listing result
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_m
        movwf   TBLPTRL, 0
        movlw   high str_dg_m
        movwf   TBLPTRH, 0
        movlw   upper str_dg_m
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_MCAP, 0, 1          ; v16: +CMT captures
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_MOVF, 0, 1          ; v16: +CMT overflow/fail
        movlb   0x02
        call    p13_app_hex
        movlw   low str_dg_w
        movwf   TBLPTRL, 0
        movlw   high str_dg_w
        movwf   TBLPTRH, 0
        movlw   upper str_dg_w
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        movf    DG_WGET, 0, 1          ; v18: w=GPLOFH window counts
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_WPRM, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_W045, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_WF03, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_WOK, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_WH11, 0, 1
        movlb   0x02
        call    p13_app_hex
        ; v20: b=<len 2hex><first3 sanitized>
        movlw   low str_dg_b
        movwf   TBLPTRL, 0
        movlw   high str_dg_b
        movwf   TBLPTRH, 0
        movlw   upper str_dg_b
        movwf   TBLPTRU, 0
        call    p13_app_str
        movlb   0x04
        swapf   DG_DBLEN, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_DBLEN, 0, 1
        movlb   0x02
        call    p13_app_hex
        movlb   0x04
        movf    DG_DB0, 0, 1
        movlb   0x02
        call    p20_app_dbchar
        movlb   0x04
        movf    DG_DB1, 0, 1
        movlb   0x02
        call    p20_app_dbchar
        movlb   0x04
        movf    DG_DB2, 0, 1
        movlb   0x02
        call    p20_app_dbchar
        ; v20: s=<8 entries of displayed 045 sequence>
        movlw   low str_dg_s
        movwf   TBLPTRL, 0
        movlw   high str_dg_s
        movwf   TBLPTRH, 0
        movlw   upper str_dg_s
        movwf   TBLPTRU, 0
        call    p13_app_str
        call    p20_app_seq
        movlw   low str_v23
        movwf   TBLPTRL, 0
        movlw   high str_v23
        movwf   TBLPTRH, 0
        movlw   upper str_v23
        movwf   TBLPTRU, 0
        call    p13_app_str
        clrf    INDF0, 0                ; NUL terminate
        bra     p13p_out

; p13_app_str: append NUL-terminated ROM string at TBLPTR to
; [FSR0+]. Clobbers W/TABLAT/TBLPTR.
p13_app_str:
        tblrd*+
        movf    TABLAT, 0, 0
        bz      p13as_out
        movwf   POSTINC0, 0
        bra     p13_app_str
p13as_out:
        return

; p13_app_hex: append low nibble of W as a hex digit to [FSR0+].
p13_app_hex:
        andlw   0x0F
        movwf   PRODH, 0                ; nibble
        sublw   0x09
        bc      p13ah_digit             ; nibble <= 9
        movf    PRODH, 0, 0
        addlw   0x37                    ; 'A' - 10
        bra     p13ah_out
p13ah_digit:
        movf    PRODH, 0, 0
        addlw   0x30                    ; '0'
p13ah_out:
        movwf   POSTINC0, 0
        return

; p20_app_dbchar: append W as a sanitized drain-body char to
; [FSR0+]: 0 -> '-', printable 0x20-0x7E as-is, else '.'.
; Clobbers W/PRODH.
p20_app_dbchar:
        iorlw   0x00
        bnz     p20ad_nz
        movlw   0x2D                    ; '-': beyond line length
        bra     p20ad_out
p20ad_nz:
        movwf   PRODH, 0
        sublw   0x1F
        bc      p20ad_dot               ; char < 0x20
        movf    PRODH, 0, 0
        sublw   0x7E
        bnc     p20ad_dot               ; char > 0x7E
        movf    PRODH, 0, 0
        bra     p20ad_out
p20ad_dot:
        movlw   0x2E                    ; '.'
p20ad_out:
        movwf   POSTINC0, 0
        return

; p20_app_seq: append the 8 displayed 045-sequence entries to
; [FSR0+]: hex digit per recorded entry (result + 8 in REC
; READ phase), '-' for unused slots, '+' in slot 8 when the
; sequence overflowed past 8 activations. DG_LEN (dead once
; the append has started) is the slot counter. Entry/exit
; BSR=2. Clobbers W/PRODH/PRODL/TBLPTR; FSR0 advances by 8.
p20_app_seq:
        movlb   0x04
        clrf    DG_LEN, 1               ; slot = 0
p20as_loop:
        movf    DG_LEN, 0, 1
        sublw   0x07
        bnz     p20as_not7
        btfsc   DG_SEQ_DSP_CNT, 7, 1    ; overflow: slot 8 is '+'
        bra     p20as_plus
p20as_not7:
        movf    DG_SEQ_DSP_CNT, 0, 1
        andlw   0x0F                    ; recorded count
        movwf   PRODL, 0
        movf    DG_LEN, 0, 1
        addlw   0x01                    ; slot + 1
        subwf   PRODL, 0, 0             ; W = count - (slot + 1)
        bc      p20as_entry             ; slot < count: recorded
        movlb   0x02
        movlw   0x2D                    ; '-': unused slot
        movwf   POSTINC0, 0
        bra     p20as_next
p20as_plus:
        movlb   0x02
        movlw   0x2B                    ; '+': more than 8 activations
        movwf   POSTINC0, 0
        bra     p20as_next
p20as_entry:
        movff   FSR0L, POSTINC1         ; save dest pointer
        movff   FSR0H, POSTINC1
        movf    DG_LEN, 0, 1
        bcf     STATUS, 0, 0            ; C=0 for rotate
        rrcf    WREG, 0, 0              ; W = slot / 2
        addlw   0xDF                    ; DG_SEQ_DSP0 offset
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0             ; packed nibble pair
        movwf   PRODL, 0
        movf    DG_LEN, 0, 1
        andlw   0x01
        bz      p20as_low               ; even slot: low nibble
        swapf   PRODL, 0, 0             ; odd slot: high nibble
        bra     p20as_hex
p20as_low:
        movf    PRODL, 0, 0
p20as_hex:
        andlw   0x0F
        movwf   PRODH, 0                ; entry value 0-15
        movlw   0xFF                    ; restore dest pointer
        movff   PLUSW1, FSR0H          ; [FSR1-1] = saved FSR0H
        movlw   0xFE
        movff   PLUSW1, FSR0L          ; [FSR1-2] = saved FSR0L
        movlw   0xFE
        addwf   FSR1L, 1, 0             ; pop both saved bytes
        movlw   0xFF
        addwfc  FSR1H, 1, 0
        movf    PRODH, 0, 0
        movlb   0x02
        call    p13_app_hex
p20as_next:
        movlb   0x04
        incf    DG_LEN, 1, 1
        movf    DG_LEN, 0, 1
        sublw   0x08
        bnz     p20as_loop
        movlb   0x02
        return

; p20_seq_rec: record one function_045 result in the current
; firing sequence. Entry BSR=2, PRODL = 045 result (0-5),
; PFLAGS bit0 = REC READ phase. Entry value = result, +8 in
; REC READ phase. Slots 0-7 stored as nibbles (even = low);
; a 9th or later activation sets the overflow bit only.
; Preserves PRODL and BSR (=2 on exit). Clobbers W/FSR0/PRODH.
p20_seq_rec:
        movlb   0x04
        movf    DG_SEQ_CUR_CNT, 0, 1
        andlw   0x0F
        sublw   0x07
        bnc     p20sr_ovf               ; count > 7: overflow only
        movf    DG_SEQ_CUR_CNT, 0, 1
        andlw   0x0F
        bcf     STATUS, 0, 0
        rrcf    WREG, 0, 0              ; W = slot / 2
        addlw   0xDA                    ; DG_SEQ_CUR0 offset
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        andlw   0x07                    ; result 0-5 (masked)
        movwf   PRODH, 0
        movlb   0x02
        btfss   PFLAGS, 0, 1            ; REC READ phase?
        bra     p20sr_val
        movlw   0x08
        addwf   PRODH, 1, 0             ; phase mark +8
p20sr_val:
        movlb   0x04
        movf    DG_SEQ_CUR_CNT, 0, 1
        andlw   0x01
        bnz     p20sr_high              ; odd slot: high nibble
        movf    INDF0, 0, 0
        andlw   0xF0
        iorwf   PRODH, 0, 0
        movwf   INDF0, 0
        bra     p20sr_inc
p20sr_high:
        swapf   PRODH, 1, 0             ; value into high nibble
        movf    INDF0, 0, 0
        andlw   0x0F
        iorwf   PRODH, 0, 0
        movwf   INDF0, 0
p20sr_inc:
        incf    DG_SEQ_CUR_CNT, 1, 1    ; count++ (bits6/7 kept)
        movlb   0x02
        return
p20sr_ovf:
        bsf     DG_SEQ_CUR_CNT, 7, 1    ; overflow past 8 entries
        movlb   0x02
        return

; p20_seq_commit: at wrap end, publish the current firing
; 045 sequence as the displayed one (DG s=) only if a send
; happened during the firing; empty poll firings leave the
; displayed sequence untouched. Current sequence is reset
; either way. Entry/exit BSR=2. Clobbers W.
p20_seq_commit:
        movlb   0x04
        btfss   DG_SEQ_CUR_CNT, 6, 1    ; send seen this firing?
        bra     p20sc_reset
        movff   0x04DA, 0x04DF          ; SEQ_CUR0..3 -> SEQ_DSP0..3
        movff   0x04DB, 0x04E0
        movff   0x04DC, 0x04E1
        movff   0x04DD, 0x04E2
        movf    DG_SEQ_CUR_CNT, 0, 1
        andlw   0x8F                    ; count + overflow, no send bit
        movwf   DG_SEQ_DSP_CNT, 1
p20sc_reset:
        clrf    DG_SEQ_CUR_CNT, 1
        movlb   0x02
        clrw                            ; wrap exit W=0 as before
        return

; ---------------------------------------------------------------------------
; patch23_tick: hook at 0x010E in the Timer0 low-priority ISR
; (replaces movf 0x2D7,W,B + iorwf 0x2D8,W,B, the zero test of
; the display timer). Decrements the 24-bit poll countdown in
; bank 4, saturating at 0, then shoulders the replaced pair so
; W and Z/N are exactly as stock. BSR is 2 in the ISR body and
; is restored to 2; FSR/PROD/TBLPTR untouched. The countdown
; is only ever reloaded by patch23_poll / consumer tail /
; boot init, never by the ISR.
; ---------------------------------------------------------------------------
patch23_tick:
        movlb   0x04
        movf    POLL_X, 0, 1
        iorwf   POLL_H, 0, 1
        iorwf   POLL_L, 0, 1
        bz      p14t_shoulder           ; already 0: saturate
        movlw   0x01
        subwf   POLL_L, 1, 1            ; low -= 1 (C=0 on borrow)
        bc      p14t_shoulder
        movlw   0x01
        subwf   POLL_H, 1, 1            ; high -= 1 (C=0 on borrow)
        bc      p14t_shoulder
        decf    POLL_X, 1, 1            ; borrow from bits16-23
p14t_shoulder:
        movlb   0x02
        movf    0xD7, 0, 1              ; shoulder: movf 0x2D7,W,B
        iorwf   0xD8, 0, 1              ; shoulder: iorwf 0x2D8,W,B
        return

; ---------------------------------------------------------------------------
; patch23_poll: hook at 0x1EF8 in the main cyclic preamble
; (replaces movf 0x2B8,W,B + iorwf 0x2B9,W,B, the zero test of
; the stock re-verification counter; BSR=2 on entry). When the
; poll countdown has expired, arms ONLY the SMS-check request
; 0x2BA (exactly what a real +CMTI increments) if the
; consumer's idle gates pass: 0x303==0 (no call/transaction),
; state 0x300 not in {3,4,5} (dial/call), 0x2E6==8 (stable
; idle). The shared timers 0x2D7/0x2D8/0x2DD/0x2DE/0x2DF are
; never written here (v3 accident lesson). If a real request
; is already pending (0x2BA!=0) that firing is the check, so
; the countdown is simply reloaded. Gates closed: defer with
; the countdown left at 0 (retried next main loop pass; no
; interrupt of call/dial/SMS processing, which never runs
; the preamble concurrently). Downstream is the normal
; consumer firing; an empty listing does nothing. The
; replaced pair is shouldered last, so W/Z/N and the
; following bnz behave exactly as stock. BSR restored to 2;
; FSR/PROD/TBLPTR untouched; no function calls.
; ---------------------------------------------------------------------------
patch23_poll:
        movlb   0x04
        movf    POLL_MAGIC, 0, 1
        sublw   0xA5
        bnz     p14p_shoulder           ; not initialized yet
        movf    POLL_X, 0, 1            ; X,H,L order: a tick between
        iorwf   POLL_H, 0, 1            ; the reads cannot fake zero
        iorwf   POLL_L, 0, 1
        bnz     p16p_notdue             ; not due yet
        movlb   0x02
        movf    P2BA, 0, 1
        bnz     p14p_reload             ; real request pending: reload
        movlb   0x03
        movf    0x03, 0, 1              ; 0x303: call/transaction flag
        bnz     p16p_defer              ; busy: defer
        movf    0x00, 0, 1              ; 0x300: state
        sublw   0x03
        bz      p16p_defer              ; dial state: defer
        movf    0x00, 0, 1
        sublw   0x04
        bz      p16p_defer              ; call state: defer
        movf    0x00, 0, 1
        sublw   0x05
        bz      p16p_defer              ; call state: defer
        movlb   0x02
        movlw   0x08
        subwf   0xE6, 0, 1              ; 0x2E6 == 8 (stable idle)?
        bnz     p16p_defer              ; not stable: defer
        incf    P2BA, 1, 1              ; arm SMS check (0x2BA only)
        movlb   0x04
        movf    DG_A, 0, 1             ; v16: poll arm count (sat F)
        sublw   0x0F
        bz      p16p_armed
        incf    DG_A, 1, 1
p16p_armed:
        bcf     DG_G, 7, 1             ; defer episode ended
p14p_reload:
        movlb   0x04
        bcf     DG_G, 7, 1             ; defer episode ended
        movlw   0x02                    ; 151899 ticks = 0x02515B
        movwf   POLL_X, 1               ; (~1 h at 23.7 ms/tick;
        movlw   0x51                    ;  X,H,L order: no fake zero)
        movwf   POLL_H, 1
        movlw   0x5B
        movwf   POLL_L, 1
        bra     p14p_shoulder
p16p_notdue:
        bcf     DG_G, 7, 1             ; new countdown cycle
        bra     p14p_shoulder
p16p_defer:
        movlb   0x04
        btfsc   DG_G, 7, 1             ; already counted this episode?
        bra     p14p_shoulder
        bsf     DG_G, 7, 1
        movf    DG_G, 0, 1             ; v16: gate-defer count (sat F)
        andlw   0x0F
        sublw   0x0F
        bz      p14p_shoulder
        incf    DG_G, 1, 1
p14p_shoulder:
        movlb   0x02
        movf    0xB8, 0, 1              ; shoulder: movf 0x2B8,W,B
        iorwf   0xB9, 0, 1              ; shoulder: iorwf 0x2B9,W,B
        return

; ---------------------------------------------------------------------------
; v16 +CMT capture / queue routines. Entry BSR=2 unless noted;
; exit BSR=2. FSR1/FSR2 (C18 stack) are never touched here;
; FSR0/PROD/TBLPTR are clobbered.
; ---------------------------------------------------------------------------
; p16_snd_pass: scan the header line at 0x0323 (max 64 chars,
; stop at CR/NUL) and collect sender digits that appear while
; the quote count equals CAP_MODE (1 = between 1st-2nd quotes,
; 3 = between 3rd-4th quotes). Digits go to Q_SND when
; CAP_STORE=1, else to scratch 0x0380 (queue full: the queued
; entry must not be overwritten). CAP_SLEN = digits collected
; (max 16), CAP_TMP = 1 if any quote was seen. A target field
; containing '/' is a timestamp (scts), not a sender: its
; digits are rejected (CAP_SLEN cleared).
p16_snd_pass:
        movlb   0x04
        clrf    CAP_I, 1
        clrf    CAP_QC, 1
        clrf    CAP_SLEN, 1
        clrf    CAP_TMP, 1
        clrf    CAP_TMP2, 1             ; '/' in target field flag
        movlb   0x02
p16sp_loop:
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x3F
        bnc     p16sp_done              ; index >= 64: scan cap
        movf    CAP_I, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODL, 0                ; header char
        movlb   0x02
        iorlw   0x00
        bz      p16sp_done              ; NUL: end of header
        sublw   0x0D
        bz      p16sp_done              ; CR: end of header
        movf    PRODL, 0, 0
        sublw   0x22                    ; '"'
        bnz     p16sp_digit
        movlb   0x04
        incf    CAP_QC, 1, 1
        movlw   0x01
        movwf   CAP_TMP, 1              ; quote seen
        bra     p16sp_next
p16sp_digit:
        movf    PRODL, 0, 0
        sublw   0x2F                    ; '/' (timestamp separator)
        bnz     p16sp_notrs
        movlb   0x04
        movf    CAP_QC, 0, 1
        subwf   CAP_MODE, 0, 1
        bnz     p16sp_next              ; not the target quote pair
        movlw   0x01
        movwf   CAP_TMP2, 1             ; target field is a timestamp
        bra     p16sp_next
p16sp_notrs:
        movf    PRODL, 0, 0
        sublw   0x39                    ; '9'
        bnc     p16sp_next              ; char > '9'
        movf    PRODL, 0, 0
        sublw   0x2F                    ; '0'-1
        bc      p16sp_next              ; char < '0'
        movlb   0x04
        movf    CAP_QC, 0, 1
        subwf   CAP_MODE, 0, 1          ; W = mode - quote count
        bnz     p16sp_next              ; not the target quote pair
        movf    CAP_SLEN, 0, 1
        sublw   0x0F
        bnc     p16sp_next              ; sender store full (16)
        call    p16_snd_store
p16sp_next:
        movlb   0x04
        incf    CAP_I, 1, 1
        bra     p16sp_loop
p16sp_done:
        movlb   0x04
        movf    CAP_TMP2, 0, 1
        bz      p16sp_ret
        clrf    CAP_SLEN, 1             ; timestamp digits rejected
p16sp_ret:
        movlb   0x02
        return

; p16_snd_store: store PRODL digit at sender[CAP_SLEN], then
; CAP_SLEN++. Entry BSR=4, exit BSR=4.
p16_snd_store:
        movf    CAP_STORE, 0, 1
        bz      p16ss_scratch
        movf    CAP_SLEN, 0, 1
        addlw   0x34                    ; Q_SND 0x0434 + length
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        bra     p16ss_put
p16ss_scratch:
        movf    CAP_SLEN, 0, 1
        addlw   0x80                    ; scratch 0x0380 + length
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
p16ss_put:
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    CAP_SLEN, 1, 1
        return

; p16_snd_plain: unquoted form +CMT: <oa>,,... Collect the
; digit run after "+CMT:" (skipping spaces and '+').
p16_snd_plain:
        movlb   0x04
        movlw   0x05
        movwf   CAP_I, 1                ; after "+CMT:"
        clrf    CAP_SLEN, 1
        movlb   0x02
p16sn_skip:
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x3F
        bnc     p16sn_done
        movf    CAP_I, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODL, 0
        movlb   0x02
        sublw   0x20                    ; space
        bz      p16sn_adv
        movf    PRODL, 0, 0
        sublw   0x2B                    ; '+'
        bnz     p16sn_digit
p16sn_adv:
        movlb   0x04
        incf    CAP_I, 1, 1
        bra     p16sn_skip
p16sn_digit:
        movf    PRODL, 0, 0
        sublw   0x39
        bnc     p16sn_done
        movf    PRODL, 0, 0
        sublw   0x2F
        bc      p16sn_done
        movlb   0x04
        movf    CAP_SLEN, 0, 1
        sublw   0x0F
        bnc     p16sn_done
        call    p16_snd_store
        incf    CAP_I, 1, 1
        movlb   0x02
        bra     p16sn_skip2
p16sn_skip2:
        ; after the first digit, no more space/'+' skipping
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x3F
        bnc     p16sn_done
        movf    CAP_I, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODL, 0
        movlb   0x02
        bra     p16sn_digit
p16sn_done:
        movlb   0x02
        return

; p16_capture: header line at 0x0323 is a +CMT header; extract
; the sender and read the body line from the stream into the
; into the queue. If the queue is full, the body is consumed
; and discarded (overflow counted). Blank body lines are
; re-read (max 3, as the 046 wrap does). Body is capped at
; 0x91 chars including the LF (v22: Q_BODY tail byte is
; POLL_X; v20 cap was 0x92, originally 0xA0). Returns
; W=1 queued, W=0 overflow/failure. DG m= counts both.
; 0x2BA is incremented on every attempt so the consumer
; fires (queue processing or an empty listing check).
p16_capture:
        movlb   0x04
        movf    Q_VALID, 0, 1
        bz      p16cap_store
        clrf    CAP_STORE, 1            ; queue full: discard mode
        bra     p16cap_snd
p16cap_store:
        movlw   0x01
        movwf   CAP_STORE, 1
p16cap_snd:
        movlw   0x01
        movwf   CAP_MODE, 1             ; digits between quotes 1-2
        movlb   0x02
        call    p16_snd_pass
        movlb   0x04
        movf    CAP_TMP, 0, 1
        movwf   CAP_OFF, 1              ; quote-seen save
        movf    CAP_SLEN, 0, 1
        bnz     p16cap_body
        movlw   0x03
        movwf   CAP_MODE, 1             ; digits between quotes 3-4
        movlb   0x02
        call    p16_snd_pass
        movlb   0x04
        movf    CAP_SLEN, 0, 1
        bnz     p16cap_body
        movf    CAP_OFF, 0, 1
        bnz     p16cap_body             ; quotes seen: no sender
        movlb   0x02
        call    p16_snd_plain           ; unquoted sender form
p16cap_body:
        movlb   0x04
        clrf    CAP_BLANK, 1
        movlb   0x02
p16cap_line:
        movlb   0x04
        clrf    CAP_TMP2, 1             ; body length this line
        movlb   0x02
        movlw   0x7E                    ; 126 ticks ~ 3 s body budget
        movwf   P2DB, 1
p16cap_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      p16cap_fail             ; body line timeout
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p16cap_rd               ; no char yet
        movlb   0x04
        movf    CAP_TMP2, 0, 1
        bnz     p16cap_notfirst
        movf    PRODL, 0, 0
        movwf   CAP_TMP, 1              ; first body char
p16cap_notfirst:
        movf    CAP_STORE, 0, 1
        bz      p16cap_nostore
        movf    CAP_TMP2, 0, 1
        sublw   0x90
        bnc     p16cap_nostore          ; body store full (0x91)
        movf    CAP_TMP2, 0, 1
        addlw   0x44                    ; Q_BODY 0x0444 + length
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
p16cap_nostore:
        movf    CAP_TMP2, 0, 1
        sublw   0x90
        bnc     p16cap_lenfull
        incf    CAP_TMP2, 1, 1
p16cap_lenfull:
        movlb   0x02
        movf    PRODL, 0, 0
        sublw   0x0A                    ; LF: body line complete
        bnz     p16cap_rd
        movlb   0x04
        movf    CAP_TMP2, 0, 1
        sublw   0x02
        bnc     p16cap_notblank         ; length > 2: real body
        movf    CAP_TMP, 0, 1
        sublw   0x0D
        bz      p16cap_blank
        movf    CAP_TMP, 0, 1
        sublw   0x0A
        bnz     p16cap_notblank
p16cap_blank:
        movf    CAP_BLANK, 0, 1
        sublw   0x03
        bz      p16cap_notblank         ; blank re-read cap reached
        incf    CAP_BLANK, 1, 1
        movlb   0x02
        bra     p16cap_line             ; next line is the body
p16cap_notblank:
        movf    CAP_STORE, 0, 1
        bz      p16cap_ovf
        movf    CAP_SLEN, 0, 1
        movwf   Q_SLEN, 1
        movf    CAP_TMP2, 0, 1
        movwf   Q_BLEN, 1
        movlw   0x01
        movwf   Q_VALID, 1
        movf    DG_MCAP, 0, 1           ; capture count (sat F)
        sublw   0x0F
        bz      p16cap_queued
        incf    DG_MCAP, 1, 1
p16cap_queued:
        movlb   0x02
        incf    P2BA, 1, 1              ; consumer request
        retlw   0x01
p16cap_ovf:
        movf    DG_MOVF, 0, 1           ; overflow count (sat F)
        sublw   0x0F
        bz      p16cap_ovfdone
        incf    DG_MOVF, 1, 1
p16cap_ovfdone:
        movlb   0x02
        incf    P2BA, 1, 1
        retlw   0x00
p16cap_fail:
        movlb   0x04
        movf    DG_MOVF, 0, 1           ; failure count (sat F)
        sublw   0x0F
        bz      p16cap_faildone
        incf    DG_MOVF, 1, 1
p16cap_faildone:
        movlb   0x02
        incf    P2BA, 1, 1
        retlw   0x00

; p16_hdr_rest: append the rest of a +CMT header line from the
; stream to 0x0323 starting at CAP_I (stored cap 64, excess
; discarded until LF). W=1 complete, W=0 timeout (counted in
; DG m= low nibble). Entry/exit BSR=2.
p16_hdr_rest:
        movlb   0x02
        movlw   0x7E                    ; 126 ticks ~ 3 s
        movwf   P2DB, 1
p16hr_rd:
        clrwdt
        movf    P2DB, 0, 1
        bz      p16hr_fail
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p16hr_rd
        sublw   0x0A                    ; LF: header complete
        bz      p16hr_ok
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x3F
        bnc     p16hr_nostore           ; stored cap 64 reached
        movf    CAP_I, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    CAP_I, 1, 1
p16hr_nostore:
        movlb   0x02
        bra     p16hr_rd
p16hr_ok:
        retlw   0x01
p16hr_fail:
        movlb   0x04
        movf    DG_MOVF, 0, 1           ; failure count (sat F)
        sublw   0x0F
        bz      p16hr_faildone
        incf    DG_MOVF, 1, 1
p16hr_faildone:
        movlb   0x02
        incf    P2BA, 1, 1              ; consumer request (listing)
        retlw   0x00

; p16_ok_wait: OK-line wait with +CMT capture (CMGS/CMGD
; response waits). Reads lines at 0x0323 (stored cap 64):
; empty/other lines are skipped, +CMT lines are captured
; (header + body) and waiting continues, ERROR/+CME/+CMS
; returns W=0, OK returns W=1, budget expiry returns W=0.
; Entry/exit BSR=2.
p16_ok_wait:
        movlb   0x02
        movlw   0x7E                    ; 126 ticks ~ 3 s
        movwf   P2DB, 1
p16ok_line:
        movlb   0x04
        clrf    CAP_I, 1
        movlb   0x02
p16ok_rd:
        clrwdt
        movf    P2DB, 0, 1
        bnz     p16ok_rd2
        goto    p16ok_fail
p16ok_rd2:
        call    F002
        movwf   PRODL, 0
        iorlw   0x00
        bz      p16ok_rd
        sublw   0x0A                    ; LF: line complete
        bnz     p16ok_store
        goto    p16ok_classify
p16ok_store:
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x3F
        bnc     p16ok_nostore
        movf    CAP_I, 0, 1
        addlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    CAP_I, 1, 1
p16ok_nostore:
        movlb   0x02
        bra     p16ok_rd
p16ok_classify:
        movlb   0x04
        movf    CAP_I, 0, 1
        bz      p16ok_line              ; empty line: skip
        sublw   0x01
        bnz     p16ok_notempty
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bz      p16ok_line              ; CR-only line: skip
p16ok_notempty:
        movlb   0x02
        ; OK exact (2 chars, or 3 with trailing CR)?
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    POSTINC0, 0, 0
        sublw   0x4F                    ; 'O'
        bnz     p16ok_notok
        movf    INDF0, 0, 0
        sublw   0x4B                    ; 'K'
        bnz     p16ok_notok
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x02
        bz      p16ok_ok
        movf    CAP_I, 0, 1
        sublw   0x03
        bnz     p16ok_notok2
        movlw   0x25
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        sublw   0x0D
        bnz     p16ok_notok2
p16ok_ok:
        movlb   0x02
        retlw   0x01
p16ok_notok2:
        movlb   0x02
p16ok_notok:
        ; +CMT header? capture and keep waiting.
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x04
        bc      p16ok_errchk            ; length < 5: cannot match
        movlb   0x02
        movlw   low str_cmt
        movwf   TBLPTRL, 0
        movlw   high str_cmt
        movwf   TBLPTRH, 0
        movlw   upper str_cmt
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p16ok_errchk
        call    p16_capture
        movlw   0x7E                    ; fresh OK wait budget
        movwf   P2DB, 1
        bra     p16ok_line
p16ok_errchk:
        movlb   0x02
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x04
        bc      p16ok_cmechk
        movlb   0x02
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
        bz      p16ok_fail
p16ok_cmechk:
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x03
        bc      p16ok_other
        movlb   0x02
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
        bz      p16ok_fail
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
        bz      p16ok_fail
p16ok_other:
        ; v18: count discarded "+CMT"-headed lines that were
        ; not captured (no colon, short, or otherwise missed)
        ; in DG_WOK (DG w= 5th digit). Display only.
        movlb   0x04
        movf    CAP_I, 0, 1
        sublw   0x03
        bc      p16ok_skip              ; length < 4: cannot match
        movlb   0x02
        movlw   low str_cmt4
        movwf   TBLPTRL, 0
        movlw   high str_cmt4
        movwf   TBLPTRH, 0
        movlw   upper str_cmt4
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x04
        call    p6_prefix
        bnz     p16ok_skip
        movlb   0x04
        movf    DG_WOK, 0, 1
        sublw   0x0F
        bz      p16ok_skip
        incf    DG_WOK, 1, 1
p16ok_skip:
        movlb   0x02
        bra     p16ok_line              ; other line: skip
p16ok_fail:
        movlb   0x02
        retlw   0x00

; patch23_urc: wraps the six function_005 call sites (main
; state machine URC classification, idle and call states).
; Shoulders function_005 with the caller's stack argument;
; if the collected line is a +CMT header, captures header +
; body into the queue and returns code 7 (the +CMTI code, so
; callers take no state action beyond the consumer request).
; A +CMT header cut off by the collect budget (code 0xFF) is
; counted as a capture failure in DG m= and the original
; code is returned. BSR preserved.
patch23_urc:
        movff   BSR, 0x02FE
        call    F005, 0                 ; W = classification code
        movlb   0x04
        movwf   CAP_CODE, 1
        movlb   0x02
        movlw   low str_cmt
        movwf   TBLPTRL, 0
        movlw   high str_cmt
        movwf   TBLPTRH, 0
        movlw   upper str_cmt
        movwf   TBLPTRU, 0
        movlw   0x23
        movwf   FSR0L, 0
        movlw   0x03
        movwf   FSR0H, 0
        movlw   0x05
        call    p6_prefix
        bnz     p16urc_orig
        movlb   0x04
        movf    CAP_CODE, 0, 1
        sublw   0xFF
        bnz     p16urc_cap
        movf    DG_MOVF, 0, 1           ; partial header: failure
        sublw   0x0F
        bz      p16urc_partdone
        incf    DG_MOVF, 1, 1
p16urc_partdone:
        movlb   0x02
        incf    P2BA, 1, 1
        bra     p16urc_orig
p16urc_cap:
        movlb   0x02
        call    p16_capture
        movlw   0x07                    ; +CMTI classification code
        movff   0x02FE, BSR
        return
p16urc_orig:
        movlb   0x04
        movf    CAP_CODE, 0, 1
        movff   0x02FE, BSR
        return

; p16_queue_act: process the queued +CMT message as one
; consumer activation. Loads sender (last 11 digits if
; longer) into 0x02AA/0x2BC and body into 0x0200/0x2BB,
; marks the read normal/consumed with an invalid captured
; index (deletion bypassed via MT_ACTIVE), then enters the
; stock F055 walk at 0x48C2. The walk's internal loop then
; lists stored messages as usual (empty under mt=2), and a
; listing capture clears MT_ACTIVE in patch11_045call.
; Entry/exit BSR=2.
p16_queue_act:
        movlb   0x04
        clrf    Q_VALID, 1              ; free the queue first, so a
                                        ; capture during the walk can
                                        ; queue the next message
        movlw   0x01
        movwf   MT_ACTIVE, 1
        movf    Q_SLEN, 0, 1
        sublw   0x0B
        bc      p16q_short              ; sender length <= 11
        movf    Q_SLEN, 0, 1
        addlw   0xF5                    ; offset = length - 11
        movwf   CAP_OFF, 1
        movlw   0x0B
        movwf   CAP_SLEN, 1
        bra     p16q_snd
p16q_short:
        clrf    CAP_OFF, 1
        movf    Q_SLEN, 0, 1
        movwf   CAP_SLEN, 1
p16q_snd:
        clrf    CAP_I, 1
p16q_sloop:
        movf    CAP_I, 0, 1
        subwf   CAP_SLEN, 0, 1          ; W = length - index
        bz      p16q_sdone
        movf    CAP_OFF, 0, 1
        addwf   CAP_I, 0, 1             ; W = index + offset
        addlw   0x34                    ; Q_SND 0x0434 + ...
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODL, 0
        movf    CAP_I, 0, 1
        addlw   0xAA                    ; sender buffer 0x02AA + index
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    CAP_I, 1, 1
        bra     p16q_sloop
p16q_sdone:
        movf    CAP_SLEN, 0, 1
        addlw   0xAA
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    INDF0, 0                ; sender NUL
        movf    CAP_SLEN, 0, 1
        movlb   0x02
        movwf   P2BC, 1                 ; sender length 0x2BC
        movlb   0x04
        clrf    CAP_I, 1
p16q_bloop:
        movf    CAP_I, 0, 1
        subwf   Q_BLEN, 0, 1            ; W = body length - index
        bz      p16q_bdone
        movf    CAP_I, 0, 1
        addlw   0x44                    ; Q_BODY 0x0444 + index
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        movf    INDF0, 0, 0
        movwf   PRODL, 0
        movf    CAP_I, 0, 1
        movwf   FSR0L, 0                ; body buffer 0x0200 + index
        movlw   0x02
        movwf   FSR0H, 0
        movf    PRODL, 0, 0
        movwf   INDF0, 0
        incf    CAP_I, 1, 1
        bra     p16q_bloop
p16q_bdone:
        movf    Q_BLEN, 0, 1
        movwf   FSR0L, 0
        movlw   0x02
        movwf   FSR0H, 0
        clrf    INDF0, 0                ; body NUL
        movf    Q_BLEN, 0, 1
        movlb   0x02
        movwf   P2BB, 1                 ; body length 0x2BB
        movlw   0xFF
        movwf   PIDXLEN, 1              ; no captured index (mt=2)
        clrf    P046RES, 1
        movf    PFLAGS, 0, 1
        andlw   0x81                    ; keep refire + phase
        iorlw   0x60                    ; normal + consumed read
        movwf   PFLAGS, 1
        movlb   0x04
        clrf    DG_R45, 1               ; DG r=0 i=- marks mt path
        movlw   0xFF
        movwf   DG_IDXLEN, 1
        clrf    DG_HDRS, 1
        clrf    DG_CMTI, 1
        setf    DG_DBLEN, 1             ; v20: no drain body line
        clrf    DG_DB0, 1
        clrf    DG_DB1, 1
        clrf    DG_DB2, 1
        movlb   0x02
        movlw   0x08                    ; class reason 8: +CMT queue
        call    p13_set_class
        call    p13_cur_store           ; CUR_* = queued fingerprint
        movlb   0x02
        nop                             ; v17: preserve session
        nop                             ; state 0x2BD (v16 forced 1,
                                        ; which made the R handler
                                        ; skip report generation)
        movlb   0x03
        clrf    0x0E, 1                 ; walk result 0x30E = 0
        movlb   0x02
        call    p16_walk
        movlb   0x04
        clrf    MT_ACTIVE, 1
        movlb   0x02
        return

; p16_walk: replicate the function_055 frame prologue and
; enter the stock walk at 0x48C2 (patch_check_reboot hook).
; The F055 epilogue returns to the caller of p16_walk.
p16_walk:
        movff   FSR2L, POSTINC1
        movff   FSR1L, FSR2L
        movlw   0x04
        addwf   FSR1L, 1, 0
        goto    0x48C2

; ---------------------------------------------------------------------------
; v18 window-loss counters (display only; behaviour unchanged).
; p18_win_match: feed WIN_CHAR to the "+CMT:" sequence matcher
; whose state byte is at FSR0 (bank 4) and whose saturating
; counter is at FSR0+1. State 0..4 = chars matched so far.
; Completion increments the counter (sat F) and resets the
; state; a mismatch restarts at 1 on '+' else 0; char 0 (no
; input from F002) leaves the state unchanged. Entry/exit
; BSR=4. Clobbers W and FSR0 (F002 already clobbers FSR0);
; PROD/TBLPTR/FSR1/FSR2 untouched.
; ---------------------------------------------------------------------------
p18_win_match:
        movf    WIN_CHAR, 0, 1
        bz      p18wm_out               ; no char: state unchanged
        movf    INDF0, 0, 0             ; state
        bz      p18wm_e0
        sublw   0x01
        bz      p18wm_e1
        movf    INDF0, 0, 0
        sublw   0x02
        bz      p18wm_e2
        movf    INDF0, 0, 0
        sublw   0x03
        bz      p18wm_e3
        movlw   0x3A                    ; state 4 expects ':'
        bra     p18wm_cmp
p18wm_e0:
        movlw   0x2B                    ; '+'
        bra     p18wm_cmp
p18wm_e1:
        movlw   0x43                    ; 'C'
        bra     p18wm_cmp
p18wm_e2:
        movlw   0x4D                    ; 'M'
        bra     p18wm_cmp
p18wm_e3:
        movlw   0x54                    ; 'T'
p18wm_cmp:
        subwf   WIN_CHAR, 0, 1          ; W = char - expected
        bnz     p18wm_miss
        incf    INDF0, 1, 0             ; state++
        movf    INDF0, 0, 0
        sublw   0x05
        bnz     p18wm_out
        clrf    INDF0, 0                ; complete: state = 0
        movlw   0x01
        movf    PLUSW0, 0, 0            ; counter at state+1
        sublw   0x0F
        bz      p18wm_out               ; saturated at F
        movlw   0x01
        incf    PLUSW0, 1, 0
        bra     p18wm_out
p18wm_miss:
        movf    WIN_CHAR, 0, 1
        sublw   0x2B                    ; '+'
        bnz     p18wm_zero
        movlw   0x01
        movwf   INDF0, 0                ; restart: '+' matched
        bra     p18wm_out
p18wm_zero:
        clrf    INDF0, 0
p18wm_out:
        return

; patch23_rd_getter / _prompt / _045: F002 call-site
; replacements in residual windows. Each shoulders F002,
; feeds the returned char to its window matcher, and returns
; the char unchanged with BSR=2 (F002's own exit bank).
; Getter sites: CLVL 0x0D94/0x0DAE, MIC 0x0F20/0x0F36.
; Prompt site: F056 prompt wait 0x4E86. 045 sites: prefix
; read 0x2C90 and header collect 0x2CAA.
patch23_rd_getter:
        call    F002, 0
        movlb   0x04
        movwf   WIN_CHAR, 1
        movlw   0xF1                    ; WIN_G_ST / DG_WGET
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        call    p18_win_match
        movf    WIN_CHAR, 0, 1
        movlb   0x02
        return
patch23_rd_prompt:
        call    F002, 0
        movlb   0x04
        movwf   WIN_CHAR, 1
        movlw   0xF3                    ; WIN_P_ST / DG_WPRM
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        call    p18_win_match
        movf    WIN_CHAR, 0, 1
        movlb   0x02
        return
patch23_rd_045:
        call    F002, 0
        movlb   0x04
        movwf   WIN_CHAR, 1
        movlw   0xF5                    ; WIN_L_ST / DG_W045
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        call    p18_win_match
        movf    WIN_CHAR, 0, 1
        movlb   0x02
        return

; patch23_f003_scan: hook at F003 entry 0x0262 (replaces
; movff FSR2L,POSTINC1, shouldered first). Scans the UART
; ring residue (buffer 0x0100, read pointer 0x2D5, count
; 0x2D6, both snapshotted) for "+CMT:" sequences and counts
; occurrences in DG_WF03, then returns into the stock F003
; body at 0x0266, which clears the ring as before. W, BSR
; and FSR0 are saved/restored; CAP_TMP/CAP_TMP2 are used as
; W-save / ring-pointer-save scratch (not live across any
; F003 call: capture paths never call F003 mid-capture).
; The scan runs before the stock RX-interrupt disable, so a
; byte arriving mid-scan may or may not be counted; the
; count snapshot bounds the scan. Display only.
patch23_f003_scan:
        movff   FSR2L, POSTINC1         ; shoulder F003 frame push
        movff   BSR, 0x04FE             ; WIN_SAV_BSR
        movlb   0x04
        movwf   CAP_TMP, 1              ; W save
        movff   FSR0L, 0x04FC           ; WIN_SAV_FSR0L
        movff   FSR0H, 0x04FD           ; WIN_SAV_FSR0H
        clrf    WIN_SCAN_ST, 1
        movlb   0x02
        movf    0xD6, 0, 1              ; ring count snapshot
        bz      p18f3_done
        movlb   0x04
        movwf   WIN_SCAN_CNT, 1
        movlb   0x02
        movf    0xD5, 0, 1              ; ring read pointer
        movwf   FSR0L, 0
        movlw   0x01
        movwf   FSR0H, 0                ; ring buffer 0x0100+ptr
p18f3_loop:
        movf    INDF0, 0, 0             ; ring char
        movlb   0x04
        movwf   WIN_CHAR, 1
        movff   FSR0L, 0x04EA           ; CAP_TMP2: ring ptr save
        movlw   0xF7                    ; WIN_SCAN_ST / DG_WF03
        movwf   FSR0L, 0
        movlw   0x04
        movwf   FSR0H, 0
        call    p18_win_match
        movff   0x04EA, FSR0L           ; restore ring pointer
        movlw   0x01
        movwf   FSR0H, 0
        incf    FSR0L, 1, 0             ; next ring slot (wraps)
        decf    WIN_SCAN_CNT, 1, 1
        bnz     p18f3_loop
p18f3_done:
        movlb   0x04
        movff   0x04FC, FSR0L
        movff   0x04FD, FSR0H
        movf    CAP_TMP, 0, 1           ; restore W
        movff   0x04FE, BSR             ; restore BSR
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
str_cmgl_read: db "AT+CMGL=\"REC READ\"\r", 0
str_cmgd_eq: db "AT+CMGD=", 0
str_reboot: db "reboot"
str_dg_r:   db "\nDG r=", 0
str_dg_i:   db " i=", 0
str_dg_c:   db " c=", 0
str_dg_h:   db " h=", 0
str_dg_t:   db " t=", 0
str_dg_k:   db " k=", 0
str_dg_d:   db " d=", 0
str_dg_p:   db " p=", 0
str_dg_q:   db " q=", 0
str_dg_n:   db " n=", 0
str_dg_a:   db " a=", 0
str_dg_g:   db " g=", 0
str_dg_l:   db " l=", 0
str_dg_m:   db " m=", 0
str_dg_w:   db " w=", 0
str_dg_b:   db " b=", 0
str_dg_s:   db " s=", 0
str_v23:    db " V23", 0
str_dg_bang: db " DG! V23", 0
str_cmt:    db "+CMT:
str_cmt_bare: db "CMT:"
str_cmt4:   db "+CMT"

        end
