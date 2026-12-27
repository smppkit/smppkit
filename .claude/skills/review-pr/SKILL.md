---
name: review-pr
description: Review a smppkit change (current branch or a PR number) against CLAUDE.md and the issues it closes, before merging. Use when asked to review, check or approve a PR or branch.
---

# Review a smppkit change before merge

Goal: catch what the author missed. Be strict, report facts with file:line, and do not fix anything unless asked.

## 1. Gather

- The diff: `git diff origin/main...HEAD` (or the PR's diff if a number is given).
- The PR title and description, and every issue it says it closes (`Closes #N`): read each issue body in full.
- `CLAUDE.md` at the head of the branch.

## 2. Scope and honesty

- [ ] The title describes what the diff actually does.
- [ ] One issue per PR. More than one: flag it, unless the issues are trivially linked.
- [ ] Every issue in `Closes #N` is fully done: check each item of the issue body against the code. Partially done → flag it and say what is missing. This is the most important check.
- [ ] Nothing unrelated is mixed in (e.g. `.gitignore` changes inside a feature PR).
- [ ] The branch name follows `fix/<issue>-...`, `feat/<issue>-...` or `docs/...`, and is not reused from an older PR.

## 3. Codec rules (from CLAUDE.md)

Search the diff for each of these:

- [ ] `as u8`, `as u16`, `as u32`, `as usize` applied to a length → must be `try_from` with an error.
- [ ] `unwrap`, `expect`, `[i]` indexing or slicing on input data in decode paths.
- [ ] Every new PDU: spec section cited and correct, whole body consumed. Trailing bytes are TLVs only for PDUs that accept optional parameters (see `.claude/smpp-pdu-reference.md`); for all others, well-formed TLVs are ignored and other trailing bytes are a decode error (header-only PDUs ignore everything).
- [ ] Every error names the field.
- [ ] Encoding validates max lengths, NUL in C-Octet Strings, and returns `EncodeError`.
- [ ] Error responses without a body decode cleanly.
- [ ] Same layout as an existing PDU → code shared, not copied.

## 4. Tests

- [ ] Each new PDU: raw wire bytes test with one comment per field, and a round trip.
- [ ] Each new limit: tested just under and just over.
- [ ] Truncation at every offset: no panic, an error each time.
- [ ] Features are exercised with real data, not only empty values (e.g. a test with actual TLVs, not just `tlvs == vec![]`).

## 5. Housekeeping

- [ ] `CHANGELOG.md` has a line under `Unreleased`.
- [ ] Public items have doc comments.
- [ ] Run `cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-features` and report the result.

## 6. Report

Answer in this shape, shortest first:

1. **Verdict**: ready to merge / merge after fixes / do not merge.
2. **Blocking**: numbered list, each with file:line and why.
3. **Non-blocking**: short list.
4. **Issues**: which `Closes #N` are fully done and which are not.
