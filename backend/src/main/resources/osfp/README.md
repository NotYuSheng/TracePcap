# OS fingerprint signatures (#1487)

Passive OS guesses from a host's TCP SYN / SYN-ACK, matched the way p0f does it.

- **`tracepcap.fp`**: TracePcap's own, small set of current systems that p0f's
  database predates (Windows 10/11, current Linux, current Apple). Checked
  first. Same format as `p0f.fp`. Licensed with TracePcap (AGPL-3.0).
- **`p0f.fp`**: p0f 3's fingerprint database, unmodified, by Michal Zalewski.
  Distributed under the GNU LGPL (version 2.1); see `LICENSE-p0f.txt` and the
  file's own header. Its signatures date from around 2014-2016, so a current
  system often matches an older family or a generic label; TracePcap gives
  those matches a lower confidence.

Only the `[tcp:request]` (SYN) and `[tcp:response]` (SYN-ACK) sections are read.
