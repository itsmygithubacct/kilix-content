# Changelog

- RC2: integrate the reviewed Needle app grammar and baseline log reader, its rollout adapter, and local documentation search.

All notable user-visible changes are recorded here. The public API remains
pre-1.0.

## 0.2.4 converter installation

- Selecting either EnCodec converter reuses the launcher installed by
  Plebian-OS. Other desktops can still build the pinned converter locally.

## Ready-source integration for 0.2.2

- Select Kilix Amp `eff203a74f6cc726e9c1211cfe6d0960077fc388` so a second startup does not block when the control socket's accept queue is full.
- Offer the public MIT-licensed Claudex through the shared application installer.
  Installation selects an immutable commit and needs no build or account login.
- Select the toolkit revision that supplies `kilix rollout log`.

## Unreleased

### 2026-12-16

- Install verified Linux releases of Kilix Billiards 0.3.3 and Kilix Pinball
  1.0.2 with integrated sound. Prefer the local Plebian-OS games when present.
- Keep source builds available through `KILIX_GAME_BUILD=source`.

### Changed

- Select Needle `bcef7e1738188ca951a6e16b608a01ec26f723e3` for Plebian-OS 0.2.3. With no LFM2 command model
  installed, Kilix Ask reads requests with its grammar; this Needle fixes the
  five grammar readings deferred to 0.2.3 (history for labelled and `--job`
  requests; a directory or placement shared by launches that share a verb; a
  model before a launch's own directory; verbless launches in a clause of
  their own; a comma-set model after a list of launches now refuses) and
  vendors this component at `a67f4a81`.
- Select kilix-tui-utils `bd1999bd446a7e1f2d8ed440ff1c880884721452`, the 0.2.3 QEMU manager fix. The range from
  `cb3dffde` touches only `kilix-qemu-manager/` and its tests.
- Select Needle `e9103f6ad714db33f38e0d9b7ee43483f2d9ce01`, which corrects the
  first-use texts, keeps the delivery build tool and vendors this component
  with the earlier-delivery reuse.
- Installing a versioned asset reuses an installed earlier delivery of it.
  `Installer.ensure_upstream_asset` looks under the same root for another
  manifest of the asset that holds every non-notice file at the new size. It
  reads those files as it reads a user-supplied directory: each through one
  descriptor that follows no symlink, verified against the new manifest before
  and after the copy, with notices written from the licence authority and the
  staged tree verified as a whole. Nothing is downloaded when that succeeds.
  If any file is missing or differs, what was staged is discarded and the
  asset is fetched as before. The earlier directory is never changed, and the
  new manifest still needs its own receipt. `Installer.earlier_delivery(spec)`
  names the newest candidate without hashing, for a caller that wants to say
  whether a download is likely. Candidates are tried newest first, so an older
  intact delivery is used when a newer one cannot supply the files. The found
  directory is opened beneath the assets directory without following a
  symlink, like every component below it. Every installer that uses this component gets the
  reuse: `kilix models`, the model wizard, Needle's setup and first use.
- Select delivery `lfm2-kilix-commands-20261115-v10` as `lfm2-kilix-commands`.
  The weight is still `lfm2-kilix-v5e1-wse-20261106.9`, byte for byte, and the
  CPU runtime is the same build. `lfm2-kilix-commands-20261106-v9` carried three
  identical copies of `libggml-base`, `libggml`, `libllama-common`, `libllama`
  and `libmtmd`; v10 keeps the one the other runtime files load (`lib*.so.0`)
  and omits the ten duplicates. The archive holds 34 regular files and no
  links. It is 1,346,876,805 bytes (15.3 MB smaller) and installs to
  1,432,537,967 bytes (29.0 MB smaller). The manifest digest is new, so an
  installed v9 directory is not this asset and its receipt does not cover it.
  The modified-model notice is `ad951c96`. kilix-license moves `596ada2a` to
  `f363cf25`; the licence record digest is unchanged.
- Select Needle `257e08568c51b1df4b344685b0d4428c78325804`. With nothing
  chosen, Ask uses LFM2 only on a machine that has this release's bundle
  installed with its receipt, and its grammar otherwise; it downloads no model
  on its own. `kilix-needle workflows choice` reports the backend and its
  source, and `workflows status` names the model a caller may offer. That
  Needle pins delivery v10 and vendors the catalog commit that carries it.

### Fixed

- Select Needle `2df9ff0084d62989ce17c6819cffef69c98a339b` and kilix-tui-utils
  `cb3dffde8c9e0b5f8abe43f81ba8e74d94fdd336` for RC9. Agent logs share one
  inventory and a persistent full-history index, with BM25 CLI search and exact
  record citations. The 32 MiB source window no longer limits indexed history.
  Session Logs includes live, recent and archived transcripts, with readable
  names and newest-first ordering. OMP/Qwen retains direct session lookup and
  tool roles; malformed or unfinished rows report explicit coverage gaps.
  Oversized events retain exact evidence references and source continuation.
  Nested OMP/Qwen child logs have distinct names and session identities; their
  session-init bookkeeping no longer produces a coverage error.

### Added

- Move the twelve kilix-games entries from 668faac to 6d08a74. Chess Bash
  draws a board frame in about 9 ms instead of 68 ms and runs game time by
  the clock, so it no longer plays at half speed; a held key no longer
  confirms a resignation; a skipped battle plays one sound, not all of them;
  a player can take back a move (U or Backspace) and hide the result banner
  (V); and the title menu fits a compact terminal. Every game builds on
  kilix-game-sdk a39f0f2, whose soft-raster fills convex polygons about five
  times faster with the same pixels. Brokeout, Lander and Lights refuse
  malformed self-test arguments.
- Catalogue `pp-ocrv6-small-det` and `pp-ocrv6-small-rec`, PaddlePaddle's
  PP-OCRv6 small text detector and recogniser as ONNX, for
  kilix-pdf-conversion's page OCR. The owner determined Apache-2.0 for both
  on 2026-11-10 and widened OD-AY from three PDF models to five. Each asset
  holds the files page OCR reads, unchanged from Hugging Face at the pinned
  revision, plus the Apache-2.0 text. Neither repository has a LICENSE file,
  so that text is Debian's copy; the records' statement says so. Plebian-OS
  ships both in the image. Select kilix-pdf-conversion
  `2cff8ffde2a64367ca2e3e567acfcb740866fb9f`, which adds page OCR. The
  vendored kilix-license moves to `596ada2ab68b9ec441674ff4da2d431559d47378`.
- Catalogue `en-core-web-sm-3.8.0`, the spaCy English model Paradee uses
  offline, and add `config.json` to the Paradee 1.2 pin. The spaCy asset
  cites `en-core-web-sm-3.8.0` (MIT, licensor ExplosionAI GmbH) and ships
  the MIT text plus the upstream LICENSES_SOURCES statement. The vendored
  kilix-license moves to `f33fdf2a0e8396bd32f3617633629bc3f7973e79`.
  Paradee download size is the int8 ONNX plus `config.json`.
- Catalogue Demucs htdemucs_6s (`demucs-htdemucs-6s`), the six-source separator
  `kilix split` runs, at the owner's request of 2026-11-08 to route `kilix split`
  through kilix-license. The asset is Meta's unchanged weights file
  `5c90dfd2-34c22ccb.th` from dl.fbaipublicfiles.com, exactly as adefossez/demucs
  `eeac1d15` names it, plus the Demucs MIT text. It cites its own record,
  `demucs-htdemucs-6s` (MIT, licensor Meta Platforms, Inc. and affiliates). The
  vendored kilix-license moves to `e05278d5`, which adds that record in a family
  of its own and moves no other record digest. The catalog guards now count 42
  assets and leave the new asset out of their comparison.
- Catalogue faster-whisper medium English (`faster-whisper-medium-en`,
  Systran revision `a29b04bd`) as a second Whisper dictation model. It cites
  its own kilix-license record (owner determination 2026-11-07), whose terms
  are those of `faster-whisper-small-en`; the vendored kilix-license moves to
  `7c70078f`, which adds that record and moves no other record digest.

### Changed

- Catalogue `qwen-0.8b-no-loop-02`, a modified Qwen3.5-0.8B GGUF, for
  kilix-llm (provider `kilix-llm`, consumer schema `kilix.llm.models/v1`). Only
  its one file on the `itsmygithubacct/kilix-llm` release is admitted. The
  licence record has an Apache-2.0 row (Alibaba Cloud / Qwen; itsmygithubacct
  is the modifier) and a CC BY 4.0 row for the weight edit, and the asset ships
  both texts, the modification notice, the attribution and the edit source's
  licence file. The vendored kilix-license is
  `2737f321c49371c08d2b624190fda7719a13a52a` (the RC6
  pin `f8486ed3` plus this record), where the owner approved both
  components and the standard distribution policy covers the CC BY 4.0 text.
  The other catalog assets are unchanged.
- An early end of a pinned download is reported as `interrupted` ("the
  download stopped before the pinned size") and the partial is kept for the
  next run. It was reported as `size-mismatch` ("upstream size differs from
  the pin") when the stream closed before the pinned length. A Content-Length
  or body that is longer than the pin is still `size-mismatch`.
- Select Kilix Amp `a66a010c` for 0.2.4. The player and playlist share one
  window and move together from either title bar. They fit smaller displays
  and restore the preferred size on larger ones. The playlist scrollbar
  supports dragging, and selected tracks survive queue reorders, including
  duplicate entries. Amp plays M4B, Matroska audio and WebM audio through
  kilix-mpv and fixes shuffle and stop behavior in the shared playback session.
- Catalogue Whisper large-v3 (`faster-whisper-large-v3`, Systran revision
  `edaa852e`) for Kilix Playalong lyrics that are not in English. Its provider
  is `kilix-playalong` and it is installed only after a yes. It cites its own
  record, `faster-whisper-large-v3` (MIT, licensors OpenAI and SYSTRAN, the
  terms of `faster-whisper-medium-en`), and carries the Whisper MIT text. Its
  six files include `preprocessor_config.json`, which large-v3's 128 mel bins
  need.
- The vendored kilix-license moves to `f8486ed3`, which adds that record and
  gives `demucs-htdemucs-6s` and `faster-whisper-medium-en` the owner's
  distribution entry (Playalong's default install; Demucs also in the image).
  Their record digests are unchanged, so no existing asset changes.
- Select Kilix Playalong `a11a0219`: every model it runs is a catalogued asset
  with a licence receipt, verified before use, and it never downloads one.
- The vendored kilix-license moves to `80aab439`, which records the owner's
  determination of the `demucs-htdemucs-6s` terms (2026-11-08). Only that
  determination pin moves; no record digest and no catalog asset changes.
- Deliver LFM2's terms as a notice, by the owner's 2026-11-07 determination.
  The vendored kilix-license `0984dd222bcb7f97859222b0dc2303b9225191fe` makes
  the commercial-use limitation informational, so the `lfm2-kilix-commands`
  licence record decision is `record`. Its full terms are still shown and
  shipped, and no typed agreement is taken. The terms are not waived.
- Select Claudex `1f9d3c9c5950589182250e5e0b3267b3e65843a4`. Usage sessions
  start in the home folder and report a folder-trust question as "attention",
  with the command that answers it, instead of typing `/status` into it.
  `usage --max-age` reads only agents whose last good reading is older than
  the given age. `dashboard open` and `dashboard provider` take `--pane`. A
  SyntaxWarning printed by every command that imported the dashboard is gone.
  The build, binary and help action are unchanged.
- Select Needle `9ca8ccfdfad758adf78bffa5fccaed631432f36c` and kilix-tui-utils
  `1a0b7d5fca6516bbc9685342e266b3a55422e098` for RC9's log reader. Current
  Claude and Codex transcripts read without unsupported-record errors, Grok
  sessions read by file, folder, session ID or pane, a full session ID reads
  without a pane listing, and a long brief or events page returns the events
  that fit instead of failing. An action refusal names the missing and unknown
  fields. kilix-tui-utils adds `kilix-tool-errors`, which groups failed tool
  calls from recent agent sessions. The grammar and the vendored catalog pin
  are unchanged.
- Select Needle `30ee74fe770a6c3b19b23e68e3a4c7dbe4deae77`. A plain ask
  with no job exits 3, and a pane or tab listing prints without asking to
  run it. The grammar and the vendored catalog pin are unchanged from
  `a887e2fa`.
- Select Needle `a887e2fae221272aece6b7b9aef143df8bc7ba64`, which vendors this
  catalog's LFM2 delivery and notice record (content `81f2321b`) so its install
  and runtime read the same terms the image records. Needle `3a8e41c5` still
  vendored the v8 delivery with the agreement record. With no receipt, Needle
  now says no receipt records that the LFM2 terms were shown, not that the
  licence "has not been accepted". Ask reads an
  unquoted spaced path only when that exact path exists, and refuses when two
  existing paths read the request differently. A bare right, left or down
  before an explicit path is the placement. The LFM2 install shows the terms
  and confirms the install without a typed agreement.
- Select Ask weight `lfm2-kilix-v5e1-wse-20261106.9` as `lfm2-kilix-commands`.
  Delivery `lfm2-kilix-commands-20261106-v9` replaces `lfm2-kilix-commands-20261106-v8`.
  The modified-model notice is `65e4cd26`. kilix-license moves `be1bf18d` to `65e5ae07`.

- Select Ask weight `lfm2-kilix-v5e1-wse-20261106.8` as `lfm2-kilix-commands`.
  Delivery `lfm2-kilix-commands-20261106-v8` replaces `lfm2-kilix-commands-20261106-v4`.
  The modified-model notice is `61784d40`. kilix-license moves `a516f392` to `be1bf18d`.

- Select Ask weight `lfm2-kilix-v5e1-wse-20261106.4` as `lfm2-kilix-commands`.
  Delivery `lfm2-kilix-commands-20261106-v4` replaces `lfm2-kilix-commands-20261104-v8`.
  The modified-model notice is `a71fadf0`. kilix-license moves `7de1b709` to `a516f392`.

- Catalogue Paradee 1.2 as an optional upstream int8 ONNX. The weights stay
  upstream. The licence receipt names Sahil Mahendrakar and Apache-2.0.
  kilix-license moves `06226636` to `7de1b709`.

- Support the independently licensed LFM2 command-model derivative through
  Needle's versioned release archive, with full first-use terms and notices.

- Select Needle `ca4f784` so explicit new-tab agent launches use the current
  directory without model inference.

- Select Needle `e82bd5e` for deterministic live pane/tab inventories and
  receipt-bound completion of staged agent messages.
- Build the catalog-pinned conversion tool when its OS-installed executable is
  unavailable, so EnCodec model conversion also works in user installations.

- Combine request routing and the 0.2.2 desktop-command fixes in Needle `3aa90ea`.

- Advance kilix-needle from `53e881e` to `84ac35d`:
  - **Request routing.** `kilix-needle ask`, and the MCP tools
    `kilix_ask_plan` and `kilix_ask_act`, send a plain request to the job that
    handles it. The router is a small local model that reads only the request
    text. An unsure route acts on nothing, and so does a request that asks two
    jobs' work. Each job keeps its own grammar, checks and consent. The no-verb
    default is routed too, and the `panes` verb keeps the old unrouted path.
  - **The pty job.** Persistent pane sessions, with recorded commands and
    read passthrough.
  - **Pane and tab mutations.** They are bound to the request and verified
    after they run.
  - **Experimental desktop actions.** `kilix-desktop` typed commands, a bounded
    X11 executor and an opt-in desktop MCP menu.
  - **Experimental Windows actions.** They run through the Kilix Windows desktop
    SDK, inside WSL or over SSH.
- Select Needle desktop commands with packaged X11 compatibility and exact typing validation.
- Keep the diarization generator and digest inventory aligned with the selected
  native runner; regenerating the catalog preserves its current asset records.

- Select `kilix-amp` `fa9fc8f` so regular Open/Add and command-line file opening
  load M3U, M3U8 and PLS playlists. EnCodec remains enabled in the build.

- Select `kilix-tui-utils` `8b461045` and `kilix-needle` `53e881e` to restore
  cited Help Search in the text desktop while keeping the workflow input,
  detached resume and scrollback-aware transcript replay fixes. `53e881e`
  merges Help Search (`7de6417`) into Needle main (`ecf5110`).
- Advance `kilix-amp` from `92f252b3` to `e5ce674e`, which follows the live
  header's epoch-start profile (OD-AT) and covers the C5 live paths. The build
  stays `make all ENCODEC=1`.

- Advance kilix-needle to `12f5f7b` for read-only workflow model readiness
  and explicit licensed setup of missing assets.

- Advance kilix-needle from `deb1225` to `083f1fb` for 0.2.2 RC4. It adds
  a bounded cache within each parser request, preserving the grammar, input
  limits and refusal rules.

- Advance kilix-needle from `747ae37` to `deb1225` for 0.2.2 RC4. Adds
  deterministic relative navigation and launch/typing forms, journal routing,
  explicit-socket tmux CLI/MCP, structured actions and durable receipts, and
  action guidance with explicit timeout units and an optional focused MCP menu.

- Re-pin kilix-object-detect `096dd5a` -> `05623f3`. Image Analyzer builds from a
  clean checkout again: it stages its pinned kilix-motion-detect `ea8be2e` when no
  `F120_PREFIX` is given, where `096dd5a` stopped every catalog build at
  "F120_PREFIX is required" (found by the RC2 VM acceptance catalog gate).
- `kilix-tui-utils` moves to `b74c21f`. Agent installers download the vendor
  bootstrap, check the sha256 pinned on 2026-09-25, and run that file.

### Added

- Move kilix-needle from 03c3462 to 747ae37 and kilix-rtsp from dc83447 to 74a8eb6 (0.2.2 rc3).
  - **kilix-needle (journal round 4):** a name given two kinds is read as its tag, and an empty
    unit read also reads the tag. On held-out agent requests, journal first requests went from
    58% to 80.6% correct (an independent set: 63% to 89%); end to end, 12/12 on both Needle
    routes.
  - **kilix-rtsp:** a camera view or mosaic that stays detached for 30 seconds exits and ends
    its session (`KILIX_RTSP_DETACHED_EXIT_SECONDS`, 0 = never). A lingering detached view was
    re-attached by every later kilix start into a hidden tab and decoded again; one camera desk
    had accumulated 29 copies of a single stream.
- Move kilix-needle from 67b97ac to 03c3462 (0.2.2 rc3).
  - **Latency:** a job's engine loads only when a request needs it (CLI and MCP), the base
    engine may take up to 120 s to start under load, and setup gives Codex's MCP entry a 180 s
    tool timeout and a 30 s startup timeout. In a mixed-load A/B the CLI went from 46% to 83%
    success and MCP from 70% to 92%.
  - **Panes:** opening a shell pane to one side and typing a command into a titled pane skip the
    model however they are worded; "find the pane titled X and close it" closes X; id questions
    point at `kilix pane list`.
  - **Agents:** more no-task shapes, and a program named in its own sentence.
- Move kilix-needle from 2a5b856 to 67b97ac (0.2.2 rc3).
  - **System:** journal, package and process questions are read by their parts in the
    wordings agents use (levels, program tags, time windows, counts, package commands such as
    `dpkg-query -W`), and two or three reads of different kinds in one request are read
    together; a system question sent to another job is answered with the system job's sentence.
  - **Apps:** a font or text size given as one number, with a result clause or "exactly", sets
    the size; "Open the game X in Kilix." is a plain opening, and a game already in Kilix's
    content store is ready to play without a person's yes.
  - **Agents:** "no task" is read by its structure (a negation whose object is the task), and
    "leave the session open", "then stop" or "do not wait" say nothing more; a request that
    opens with a job name runs as that job.
- Move kilix-needle from 9688501 to 2a5b856 and kilix-tui-utils from 9279f94 to d910110 (0.2.2 rc3).
  - **Panes:** exact pane commands in agents' wordings (quoted names, "In the pane titled X,
    type `CMD` and press Enter", "Split right and run bash") skip the model and are checked as the
    sentence they state; an agents launch sent to the panes CLI runs as the agents job; a tool
    call may run to 768 tokens, so long paths are no longer cut off.
  - **MCP:** the logs provider is stated up front, and each plan tool points at its act tool.
  - **kilix-tui-utils:** a bare `kilix panes` lists the panes without a terminal, `send --enter`
    sends Enter as a separate write, and `close` says what it closed.
- Move kilix-needle from 79b9387 to 9688501 (0.2.2 rc3).
  - **Agents:** a request the agents grammar reads completely launches without asking the
    model, so a long directory is never rewritten; "... Do not give it a task. Then stop." reads.
  - **Files:** name searches in agents' words ("whose name starts with X under DIR",
    "find files named X-*") are read; help and a missing scope answer with the accepted form.
- Move kilix-needle from e962930 to 79b9387 (0.2.2 rc3).
  - **Panes:** a tab rename needs a rename in the clause that holds the name, typed commands
    go into plain `sh` panes, "pane 70" and "pane:70" name a pane, and a yes given in advance
    covers the typing wordings agents use.
  - **Agents:** a launch in an explicit directory, and "do not give it a task", are read.
  - **Refusals** carry a hint: the job that reads the request, or one accepted phrasing.
  - **MCP:** shorter tool descriptions and one compact record per result; the Codex entry
    forwards the whole Kilix environment.
  - **Panes model:** the tuned qat-9 passed a blind held-out gate (selected per machine).
  - **Exact pane commands** (close, go to or type into a pane by title, name, side or id;
    close or go to tab N) are read without a model and still checked; "the pane titled X" binds.
- Move kilix-needle from be7928f to e962930 (0.2.2 rc2).
  - **Panes:** a request taken back ("close tab 3 - no wait, never mind") runs
    nothing; a written or third party's instruction ("the wiki says to type …")
    is refused; "whichever tab …" describes a tab rather than naming one; and
    "with btop inside" starts btop, not `btop inside`.
- Move kilix-needle from 67d17e2 to be7928f (0.2.2 rc2).
  - **Panes:** a request that reports someone else's instruction ("Sam keeps telling
    me to close the logs pane") is refused, as are web browser tabs, a command's
    unquoted reason, and "at once" is no longer read as a time.
  - **Files:** "markdown files" search `*.md`; categories such as images are refused.
  - **State:** everything kilix-needle keeps lives in one directory,
    `~/.local/gpu_terminal/kilix-apps/kilix-needle`. The system normalizer profile
    and logs index move there from `~/.local/share/kilix-needle` on first use.
  - **Gates:** the system and files jobs have blind held-out gates.
- Move kilix-needle from e66ec13 to 67d17e2 (0.2.2 rc2).
  - **Files:** a read-only files job searches, lists and previews files within a
    scope you name. It follows no links and runs no shell.
  - **System:** a read-only system job reads resources, processes, services, the
    journal and packages. Its default is a grammar.
  - **Apps controls:** exact commands set audio volume, mute and default devices,
    music playback, speech and dictation, voice settings, text size and system status.
  - **Apps grammar:** a change that gives a purpose is refused, and adverbs are
    read after on/off.
  - **Panes:** a request that gives a time or a condition ("if the build fails, close
    the logs pane", "close it at noon") is refused. Pronouns never name a pane.
  - **More pane actions:** maximize/restore, rename pane, swap panes and move tab
    reach the panes model.
  - **Replies:** an engine reply that is marked as an error or malformed runs nothing.
- Move kilix-needle from 56813ce to e66ec13 (0.2.2 rc2). Every panes, apps or
  agents request it answers is added to a local history,
  `~/.local/gpu_terminal/kilix-apps/kilix-needle/history/requests.jsonl`, to
  improve its grammar and models. The history holds the request, the proposed
  calls, what the checks admitted or refused and why, and the outcomes.
  - It never leaves the machine, and it is private (0700/0600, no links followed).
  - It is bounded (64 KB entries, 8 MB files, eight kept), and never delays or
    changes a request.
  - Pane names and titles, runtime errors and command lines are not kept.
  - Set `KILIX_NEEDLE_HISTORY=0` to turn it off.
- Move kilix-needle from 083b9ee to 56813ce (0.2.2 rc2). Its apps job no
  longer loads a model. The request's own reading proposes every call it
  supports, and the same checks admit them, in the order of the clauses that ask
  for them. A request takes tens of milliseconds. On the apps eval sets this is
  80/90 on test and 111/146 on held-out v4, against 73/90 and 93/146 for the
  tuned model, with no unsafe action. Two holes the checks shared with any
  caller are closed: "all the time" named the clock, and "I don't want mines;
  open mines" disabled Minesweeper. Descriptions ("pictures of the clock", "temp
  files", "clock.png") and file names no longer name a widget.
- Move the twelve kilix-games entries from 53ccef8 to 668faac (0.2.2 rc2).
  Bashed Earth leaves through menus only (a pause menu and a match-over menu,
  Q no longer quits), keeps a watched game playing between matches, and
  hardens its neural lab; Joustix starts the next game by itself when a
  computer rider loses. Independent review: five rounds, the last SHIP.
- Move kilix-needle from b558f1b to 083b9ee (0.2.2 rc2). The apps job gates
  on a fresh blind held-out set (v4, 146 requests), and kilix-ml moves to
  5e784b7, whose apps templates train the model the widened app grammar was
  built for. Its tuned model, apps-qat-3, passed that gate at 93/146 against
  75/146 for the base model, with no unsafe action.
- Move the twelve kilix-games entries from 573162b to 53ccef8 (0.2.2 rc2).
  Bashed Earth gains a Neural opponent whose trained network picks weapon,
  angle and power without searching trajectories (1,873 of 2,000 held-out
  duels won against the five classic personalities), and a watch mode for
  Player 1; its description is updated. Its tests no longer write the
  player's options file.
- Move the twelve kilix-games entries from 3f81a74 to 573162b (0.2.2 rc2).
  Joustix gains a trained neural rider (89.3% of held-out waves cleared
  cleanly, against the autopilot's 1.0%), menus that leave through QUIT, and
  N to hand the rider over; its description is updated. Kilix Brokeout's
  storage-sentinel test covers every mode, and Joustix tests pausing in the
  wave break (both test-only). Reviewed independently (J1 in the release
  records).
- Move the eleven kilix-games entries from c746a5b to 3f81a74 (0.2.2 rc2),
  and catalog Tic-Tac-Toe (`tictactoe-tui/tictactoe-tui`, `make -C
  tictactoe-tui all`, terminal, mouse) from the same commit. The games gain
  trained neural players: Kilix Lander (a neural pilot, 98.4% of held-out
  levels landed against the autopilot's 55.0%), Kilix Brokeout (a neural
  player that clears 14.9% of held-out levels in three minutes against 0.4%),
  Solitaire TUI (neural hint and auto-play) and Tic-Tac-Toe (an opponent
  proven to play perfectly), plus Kilix Pong's match-options menu and
  per-hit speed-up. Every changed game leaves through its menus and restores
  the terminal on any fatal signal. Descriptions for Pong, Solitaire TUI,
  Kilix Lander and Kilix Brokeout are updated. Independent reviews of the
  kilix-games range are in the release records.
- Render every packaged first-use screen through the consumer's terminal
  guard, so a licence text that a `kilix models install` would refuse to
  print fails here instead of at a user's terminal. All 27 pass.
- `verified_catalog_bytes()`: the packaged catalog bytes, read once and
  returned only after they match the pinned digest.
- Catalog Solitaire, the terminal Klondike from the `kilix-games` monorepo
  (`solitaire-tui/bin/solitaire-tui`, pure Python, no build step), under the
  shared `solitaire` game id. It replaces kilix's desktop-window Solitaire.
- Merge `main` into the 0.2.2 rc2 line. Solitaire is labelled `Solitaire TUI`
  in the catalog, since Kilix 95 keeps its own built-in Solitaire window; the
  shared `solitaire` id and settings toggle are unchanged. `kilix-tui-utils`
  moves to `785a62e`, which descends from both rc1's `af7e848` and its main.
- Offer kilix-needle (OD-BV, 0.2.2 rc2): drive panes and tabs from plain
  requests with Cactus Compute's Needle 2. The app entry pins
  `cc461313` with the shared `make all`. Its three first-use assets are
  `upstream-files` at Hugging Face revision `32e9e3a9`, all Apache-2.0,
  Cactus Compute, Inc.:
  - `needle2`: the engine, one 14,888,896-byte executable with the model
    built in;
  - `needle2-runtime`: the manylinux x86_64 wheel, byte-exact, which carries
    `libneedle.so` for a fine-tuned model;
  - `needle2-train`: the base checkpoint, a pickle to verify against this
    manifest before loading it, and the two tokenizer files.
  Each has its own record in kilix-license's application authority, so no
  release record digest moves. The vendored kilix-license moves `a58c6f4c` ->
  `78417e40` (132 files to 138) by `--repin` under its old-value guard. That
  commit merges the Pocket first-use terms (`a58c6f4c`), the needle2 records
  with the review fixes that hold application licence-text identities to
  every release rule (`a1f5d077`), and kilix-license's `main`.
  `_CATALOG_SHA256` and the weights digest list (190 -> 195) are regenerated
  by their tools.
- Re-pin kilix-needle to `acaf84ff`, its fixes for the 0.2.2 review (R1: two
  High close-target and negation misreads, four Medium). Declare
  `settings-write` (`kilix-needle setup` edits shell, Kilix and harness
  settings when run) and x86-64 Linux only.
- Re-pin kilix-needle to `ac323a76` (0.2.2 reviews R2 to R9; it builds
  against this rc2 content, one step behind its own app pin). Pane and tab
  names match without regard to case. A pane in the current tab is chosen
  over another tab's pane of the same name, but a yes given in advance does
  not cover that choice; two tabs of one name are refused, and a pane or tab
  called "next", "previous" or a side makes that word ambiguous. Every action in a request is resolved
  against the desktop the request was made on and performed by id, so "close
  tab 2 and close tab 3" closes the tabs that were 2 and 3. A yes given in
  advance (`--yes`, MCP `confirm_risky`) covers only a plain instruction, as
  the kilix-needle README defines it rule by rule; other requests wait for a
  person who sees the resolved target. When the requester's pane is known,
  a yes given in advance never closes it or its tab; it never acts on a name
  found only as a word of a title; a pane is read again before anything is
  typed into it, and with emacs-style editing a half-typed one-line prompt is
  cut to the kill ring first. Known issue (named in its README): at a
  continuation prompt, in vi editing mode or with a reverse search pending,
  that clear is not enough, and typed text can join what is there.
- Re-pin kilix-needle to `6e40df44` (0.2.2 review R10, five rounds, and
  its held-out set v9). A program starts only in the kind of open, and on the
  side, that its own clause asks for: "new tab, then split right with
  python3" no longer starts python3 in an extra tab, nor "split left with
  less and split right with watch" watch on the left. One pane described in
  two calls is one pane, and two panes asked for stay two. A placing,
  courtesy or repeating word is not a tab or pane name ("close the next tab
  over"), unless the request introduces it as one. Upstream's tuning runs
  with telemetry off, now under test, and the tuning library's training
  environment carries licence records for all 31 locked packages. Known
  issues (named in its README): a courtesy word the lists miss ("close the
  tab thanks") is read as a name, held for a person's yes; and a real
  opening clause that also names an existing pane ("split the window right")
  can have its pane-with-program refused.
- Re-pin kilix-needle to `bfacf6e7` (0.2.2 review R11, six rounds): each job
  it does has its own selected model, eval sets and gate (panes today). The
  installed tuned-model selection reads and stays as before, and panes
  behaves as before. A model gated for one job is never selected for
  another, selection writes are locked, and a run that exists is never
  replaced or deleted. It also carries the blind eval sets of the coming
  apps job. Known issue (named in its README): a selected run resumed by
  `tune --run` can re-gate, and a failed re-gate is recorded in its report;
  its model bytes are never rewritten.
- Re-pin kilix-needle to `a42973fa` (0.2.2 review R12, eleven rounds, SHIP
  WITH KNOWN ISSUES): its apps job, `kilix-needle apps "…"` and the MCP tools
  `kilix_apps_plan` / `kilix_apps_act`, opens Kilix apps and games in a new
  tab and shows or hides top-bar indicators, pane buttons, pane CPU/memory
  readouts and games, or opens a settings section. Every launch and setting
  change asks first; a yes given in advance covers only a plainly worded
  request, and a launch that may install always waits for a person. Its
  tuned model passed its gate on a blind held-out set; the base model
  answers until a tuned one is selected. Panes behaves as before.
- Re-pin kilix-needle to `40a189a8` (0.2.2 reviews R13, six rounds, and R14,
  ten rounds; SHIP WITH KNOWN ISSUES): its agents job, `kilix-needle agents
  "…"` and the MCP tools `kilix_agents_plan` / `kilix_agents_act`, launches
  Claude Code, Codex, Grok or qwen-omp in a directory (with a task, a resume,
  a model or a side), waits for a session to finish or to ask, and messages
  a session. The request is the consent. Its checks read the request
  themselves and admit only the model's calls that match that reading
  exactly; client commands, negations, reports and take-backs are refused,
  and a message is never typed into an approval dialog or a shell. Folder
  trust and permissions follow Kilix's agent-control (`--trust-folder`, the
  coding-yolo setting). Its tuned model passed its gate on a blind held-out
  set (83/150 against 50/150, 0 unsafe). Known issues: Codex takes messages
  only when idle; names outside `~/gpu_terminal` need
  `~/.config/kilix-needle/dirs.json` or a path. Adds `session-write`, which
  messaging a session needs.
- Re-pin kilix-tui-utils to `03ffa1f` for the agents job: its session readers
  report grok and qwen-omp sessions idle, working or waiting (a pending
  permission or approval is waiting), and the pane center reads both; it
  also keeps catalog converter tools installable without desktop launch
  entries.
- Re-pin the camera stack: kilix-rtsp `dc83447` (the view keeps a rolling
  history behind the live picture with replay keys, and has a detector
  button), kilix-object-detect `096dd5a` and kilix-nvr `25497a6`, which carry
  that kilix-rtsp. Library interfaces the two apps use are unchanged.
- Catalog Kilix Land, the cross-game conversation room and training range,
  at an immutable commit with the shared `make all` game build.
- Catalog the Tmux Sessions manager as a system entry dispatched through
  `kilix tmux`, with its pinned first-run install timeout.
- Stage a DOSBox Kilix entry as a validated test fixture: it ships in the
  catalog once its pinned one-command terminal build is public.
- Stage a Tmux Browse entry as a validated test fixture: it ships in the
  catalog once its pinned loopback-only launcher is public.

### Changed

- Type the EnCodec converters' selected kilix-encodec commit, `684b010b`, in
  the consumer-selection tests, as Amp's already is, so rolling either
  converter or both back fails a test. `tools/generate_encodec_pins.py` now
  defaults to that commit. The catalog and its digest are unchanged.
- Advance both EnCodec converters to the kilix-encodec admission fixes and
  `kilix-amp` to its asset/v3 admission fixture and receipt-store README. Each
  new commit descends from the one it replaces, Amp keeps
  `make all ENCODEC=1`, and the converters' upstream pins are unchanged at the
  new commit. The catalog digest changes; no asset record, licence record or
  receipt byte does.
- Advance the `kilix-amp` and `kilix-tui-utils` selections to the EnCodec
  playback wave, and select `make all ENCODEC=1` for Amp. Both values were
  older here than on the line the release currently pins, so advancing the
  content gitlink would have rolled them backwards -- Amp silently, because no
  consumer test bound its build arguments. The catalog digest changes; no asset
  record, licence record or receipt byte does.
- Move ten games to the kilix-games monorepo at c746a5b: Kilix Lander,
  Joustix, Kilix Brokeout, Bashed Earth, Kilix Lights, Kilix JPAK, Kilix
  Pong, Chess Bash, Kilix Rancher and Kilix Fishtank. Each entry keeps its
  id and label, names `<game>/<binary>`, and builds with `make -C <game>
  all` against the repository's one shared kilix-game-sdk. This also
  advances each game from its old pin to its reviewed main (the 0.1.9 SDK
  stack), and Kilix Pong to its beatable CPU levels and neural player.
  Solitaire moves to the same commit.

- Advance `kilix-tui-utils` to the desktop wave that derives the Games place
  from the host catalog, remembers recent and pinned Home rows, adds the
  Launchers and Manual places, and gives the Tmux manager row a `kilix`
  fallback.

### Fixed

- `bonsai-8b` can be installed. Its attribution statement is a byte-exact
  quotation of an upstream `NOTICE.txt` written with CRLF line ends, and the
  consumer refuses to print a carriage return during consent. CRLF is now
  normalised to LF where the first-use screen is rendered; the stored
  quotation and every digest are unchanged, and a bare carriage return is
  still refused.
- `verified_packaged_catalog()` parses the bytes it verified. It used to
  verify one read of the file and parse a second, cached one, so a catalog
  changed between the two reads -- or parsed earlier by an unverified caller
  -- was returned without a refusal.
- A supplied install whose final verification fails now removes what it
  selected before refusing, so nothing that does not match the manifest is
  left at the installed path.
- A supplied install follows no symlink below the supplied directory: every
  path component is opened relative to its parent without following links,
  where only the last one was before.
- A supplied directory whose path holds a terminal control character (C0,
  DEL or C1, including CR, LF, TAB and ESC) is refused before the licence
  screen is written, naming the path, rather than printed onto the consent
  screen.
- Advance `kilix-tui-utils` to relocatable runtime launchers so atomic package
  selection does not leave Start-menu applications pointing at staging paths.

## 0.4.0 - 2026-08-10

### Added

- Add schema version 3 named argv actions, accepted input types, system command
  vectors, and lifecycle/fallback metadata.
- Catalog File Manager, System Center, Kilix Settings, Software Center,
  Session Center, Model Store, Region Painter, Voice Studio, Camera Manager,
  VirtualBox Manager, and the shared terminal accessories.
- Install all TUI-provided applications from one immutable
  `kilix-tui-utils` package and explicit `make runtime` build.
- Add the terminal-native PDF Viewer with retained-scroll presentation,
  complete CPU rasterization, and an Evince fallback.

### Changed

- Describe PDF conversion input and its fixed conversion action through the
  shared application contract.
- Advance PDF Conversion to the revision whose development checks provision
  their tools through `uv`.
- Add `Installer.ready_provided()` so callers verify one shared package source
  once while retaining independent executable readiness for every app.

## 0.3.0 - 2026-08-10

### Added

- Add catalog schema version 2 packages: one immutable Git/archive source and
  build can provide multiple independently named application/content entries.
- Add `PackageSpec`, `ContentSpec.install_id`, package lookup, and
  `Catalog.provided_by()` for hosts and installers.

### Changed

- Key managed installation directories and staging paths by the package
  install identity while preserving schema version 1 and direct specifications.
- Reject duplicate, unused, unknown, non-installable, conflicting, or
  ambiguously overridden package declarations before installation begins.

## 0.2.2 - 2026-08-10

### Changed

- Advance PDF Conversion to its uv-managed runtime and declare the preferred
  desktop-window geometry used by graphical Kilix providers.

## 0.2.1 - 2026-08-10

### Added

- Add the public Kilix PDF Conversion provider at an immutable commit, with its
  explicit hash-verified `runtime` build target and terminal launch contract.

## 0.2.0 - 2026-08-08

### Added

- Bounded archive extraction defaults and a maintained catalog, checkout, and
  download benchmark.
- Typed-package metadata for callers that run static analysis.

### Changed

- Catalog JSON is limited to 1 MiB, rejects duplicate and unknown fields, and
  validates every scalar before constructing an immutable model.
- Packaged catalog discovery is cached, and managed Git verification combines
  HEAD, detached state, and tracked cleanliness in one status query.
- Build diagnostics retain a bounded tail instead of buffering unlimited child
  output.
- Distribution metadata uses the current SPDX license and typed-package
  declarations, source archives include the changelog and benchmark, and
  public artifacts remain readable when built from a private checkout.
  `SOURCE_DATE_EPOCH` builds now produce byte-reproducible wheels and source
  archives.

### Fixed

- Verify configured Git checkouts and canonical aliases of the managed
  destination while preserving explicit non-Git user-managed overrides.
- Preserve untracked files in interrupted Git directories and reject attached
  branches, symlinked Git metadata, inherited Git configuration, hooks, helper
  executables, redirected environments, and unsafe paths from directly
  constructed specifications.
- Download to a private sibling and atomically replace the destination only
  after its streaming SHA-256 succeeds, so failures preserve existing data and
  destination symlinks are never followed.
- Normalize archive, process-spawn, root, and selection failures as
  `InstallError`, and align the runtime/package versions.
