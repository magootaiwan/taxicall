; TaxiCall G3 v5 patch (PIC18F8722, MPLAB C18 firmware)
; Method-2 strengthening of the module-settings re-verification,
; layered on v1 (SMS reboot) + v2 (auto recovery) + v4 (SMS clear fix).
; Placed at program memory 0x64A0 (v4 block ends at 0x649B).
; See v5-report.md for the full design rationale.
;
; v5 changes (the in-place byte edits are done by make_patched_hex_v5.py,
; this file only carries the one new routine):
;  (1) Re-verification period: reload value 2880 -> 40 at all four
;      reload sites (in-place literal edits, not here).
;  (2) Gate relaxation at label_414: the 0x2E6 test changes from
;      "== 8" to "(value & 7) == 0", i.e. 0x2E6 in {0, 8} (in-place
;      edit, not here). 0x2E6 is the RF5/RB4 debounce counter, clamped
;      to 0..8 by the ISR, so both stable ends now open the gate;
;      only the transient 1..7 stays closed. The 0x303==0 condition
;      and the SMS consumer's own gate are unchanged.
;  (3) This routine: after function_043 actually re-applies AT+CNMI
;      (it is only called when the read-back check found CNMI unset),
;      raise the very same SMS-check request a real +CMTI raises
;      (incf 0x2BA), so queued UNREAD messages are drained once by the
;      existing consumer (with the v4 drain) at the next monitoring
;      pass. No display/shared timer registers are touched, and the
;      kick fires only on an actual CNMI loss event - never in
;      normal operation.
;
; BSR/W discipline of patch_v5_kick: the caller at 0x1F22 is reached
; with BSR = 2 (the gate code issues movlb 0x2 first). function_043
; is a plain C18 function; its return value in W must survive, and
; the caller's next instructions (movwf INDF2,A at 0x1F26, then
; movlb 0x2 at 0x1F28) do not depend on BSR or on the flags, except
; that W must be function_043's result. incf with F destination
; leaves W untouched, so the sequence below is safe.

        list    p=18f8722

F043    equ     0x2C1E

        org     0x64A0

; ---------------------------------------------------------------------------
; patch_v5_kick: hook H6 at 0x01F22 (label_414's "call function_043").
; Shoulders the CNMI re-apply, then posts one SMS-check request
; (0x2BA++) exactly like the +CMTI handler at 0x05AE does.
; ---------------------------------------------------------------------------
patch_v5_kick:
        call    F043, 0                 ; shoulder: AT+CNMI=1,1,0,0,0 (W = result)
        movlb   0x02
        incf    0xBA, 1, 1              ; RAM 0x2BA++ (SMS check request)
        return

        end
