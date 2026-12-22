# Review instructions

Failure in this repo means one of these. Each is always Important:

- A tool or test sends traffic to a real host, domain, or network instead of
  local data.
- A secret, real target data, or a live (not defanged) indicator gets committed.
- A README or report states a result, sample output, or fact that a real run or
  a primary source does not back up.
- An offensive tool loses its authorized-use note.

Rules:

- A claim about behavior needs a file and a line as evidence.
- If a bug is part of a pattern, say so, so every case gets fixed.
- When input parsing changes (ports, IP ranges, lengths, file paths), check the
  bounds and the error path, because that is where these tools broke before.
- When a report changes, check that every new claim cites NVD, CISA, or a
  vendor advisory.
- Skip anything `scripts/check.sh` already checks.
- Style and naming are a Nit. Report five of those at most.
