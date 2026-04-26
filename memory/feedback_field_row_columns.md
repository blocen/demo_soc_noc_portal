---
name: Always use explicit grid column counts for field rows
description: field-row must use repeat(N,1fr) not auto-fit to prevent wrapping in DE/ES
type: feedback
---

Always set `grid-template-columns: repeat(N, 1fr)` explicitly on every `.field-row` that has a fixed number of fields — never rely on `auto-fit` or `auto-fill`.

**Why:** `repeat(auto-fit, minmax(140px, 1fr))` wraps when DE/ES label text is wider than the minmax minimum, breaking inputs onto multiple lines. The user caught this repeatedly and was frustrated.

**How to apply:** Count the fields in the row and set the column count explicitly:
- 4 fields → `grid-template-columns: repeat(4, 1fr)`
- 3 fields → `grid-template-columns: repeat(3, 1fr)`
Also always pair `.field-row` with `flex:1; margin-bottom:0` when inside an outer flex wrapper, and keep the button group with `align-items:center` so run-btn and `?` stay vertically aligned.
