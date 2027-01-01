# Wireless defaults

## 2.4G band width (HE40 seed)

First boot seeds the 2.4G radio to HE40 for peak rate (once only; a
manual change is never reverted). In dense environments with many
neighbouring networks, HE40 occupies twice the airtime and can drag
the whole 2.4G band down. There, switch the 2.4G radio htmode to
HE20 in LuCI (Network -> Wireless -> 2.4G radio -> HT mode).
