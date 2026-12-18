;
; TracePcap's own OS fingerprints (#1487), in p0f 3's format, checked before p0f.fp.
; Current systems p0f's database predates. Licensed with TracePcap (AGPL-3.0).
;
; Format: sig = ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass (see p0f's README, section 5).
; Only signatures seen in many captures belong here; each keeps its label specific enough to act on.
;

[tcp:request]

; Windows 10 and 11: a 64240 window (44 x 1460), scale 8, no timestamps.
label = s:win:Windows:10 or 11
sig   = *:128:0:*:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0
sig   = *:128:0:*:65535,8:mss,nop,ws,nop,nop,sok:df,id+:0

; Linux 4.x-6.x (and Android on those kernels): 64240 window, scale 7, timestamps.
label = s:unix:Linux:4.x-6.x
sig   = *:64:0:*:64240,7:mss,sok,ts,nop,ws:df,id+:0
sig   = *:64:0:*:65495,7:mss,sok,ts,nop,ws:df,id+:0

; macOS and iOS: a 65535 window, scale 6, timestamps and an end-of-options pad.
label = s:unix:Apple:macOS or iOS
sig   = *:64:0:*:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0

[tcp:response]

label = s:win:Windows:10 or 11 / Server 2016+
sig   = *:128:0:*:65535,8:mss,nop,ws,sok,ts:df,id+:0
sig   = *:128:0:*:8192,8:mss,nop,ws,nop,nop,sok:df,id+:0

label = s:unix:Linux:4.x-6.x
sig   = *:64:0:*:65160,7:mss,sok,ts,nop,ws:df:0
sig   = *:64:0:*:64240,7:mss,nop,nop,sok,nop,ws:df:0
