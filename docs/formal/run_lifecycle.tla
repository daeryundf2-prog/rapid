--------------------------- MODULE run_lifecycle ---------------------------
EXTENDS Naturals, Sequences, FiniteSets

(*
Whole-stage JSON reuse and one review decision. A binding identifies an output
generation. A directory can hold a new generation after a rejected resume.
Two evidence roots and two fingerprints exercise both cross-root reuse and
changed bytes at one root. Three replay slots permit two off-pointer matches.

Run from docs/formal with an offline TLC installation:
  java -cp /path/to/tla2tools.jar tlc2.TLC -config run_lifecycle.cfg run_lifecycle

The model abstracts hashes as collision-free values, complete files as atomic
writes, and row identity as normalized source content (_Rows.identity). A
saved bookmark digest or the original indexed artifact supplies the reference
row. tests/test_replay_indexed_artifact.py exercises stale original and replay
artifact indexes with inline and streamed rows. Other SQL target tables, hash
construction, per-file delta merges and concurrent writers are outside this
whole-stage model.
*)

CONSTANTS Evidence, Fingerprints, Identities, Missing
Inputs  == Evidence \X Fingerprints
Engines == {"python", "rust"}
Slots   == 1..2
NoAttachment == [pointer |-> 0, target |-> Missing]

VARIABLES phase, input, request, output, origin, mark, replayRows, attached, reuseProof
vars == <<phase, input, request, output, origin, mark, replayRows, attached, reuseProof>>

(* origin records the actual decoder calls and evidence at build time. Resume
   never edits it to match a new request. mark.reviewed is the independent
   record of what the analyst saw when saving this verdict or note. *)
Init ==
    /\ phase = "new" /\ reuseProof = Missing
    /\ input = Missing /\ request = Missing
    /\ output = Missing /\ origin = Missing /\ mark = Missing
    /\ replayRows = <<>> /\ attached = NoAttachment

Start(i, e) ==
    /\ phase = "new"
    /\ phase' = "building" /\ input' = i /\ request' = e
    /\ UNCHANGED <<output, origin, mark, replayRows, attached, reuseProof>>

(* A requested Rust build may execute Python for any given row. The producer
   returns its execution provenance with the row; the run request alone
   cannot establish who decoded it. *)
Build(ids, executed) ==
    /\ phase = "building"
    /\ \A p \in Slots : executed[p] \in {"python", request}
    /\ origin' = [input |-> input, option |-> request, engines |-> executed]
    /\ output' = [binding |-> input, option |-> request,
                   rows |-> [p \in Slots |->
                                [id |-> ids[p], engine |-> executed[p]]]]
    /\ phase' = "published"
    /\ UNCHANGED <<input, request, mark, replayRows, attached, reuseProof>>

Checkpoint(status) ==
    /\ phase = "published"
    /\ phase' = status
    /\ UNCHANGED <<input, request, output, origin, mark, replayRows, attached, reuseProof>>

(* stage_payload_incomplete, stage_reuse_binding_matches and the fingerprint
   gates in core/run. An unproven fingerprint forces a rebuild even if the
   visible key matches. option represents an output-affecting engine option. *)
Resume(i, e, proven) ==
    /\ phase \in {"complete", "partial"}
    /\ input' = i /\ request' = e
    /\ IF phase = "complete" /\ proven /\ output.binding = i /\ output.option = e
          THEN /\ phase' = "published" /\ reuseProof' = proven
               /\ UNCHANGED <<output, origin>>
          ELSE /\ phase' = "building" /\ reuseProof' = Missing
               /\ output' = Missing /\ origin' = Missing
    /\ UNCHANGED <<mark, replayRows, attached>>

(* A legacy bookmark may contain only a pointer. reviewed remembers the
   analyst's observation even when the saved file lacks the original digest;
   only the invariant may consult that ghost field. *)
Review(p, hasReference) ==
    /\ phase \in {"partial", "complete"}
    /\ mark' = [pointer |-> p,
                reference |-> IF hasReference THEN output.rows[p] ELSE Missing,
                reviewed |-> output.rows[p].id]
    /\ UNCHANGED <<phase, input, request, output, origin, replayRows, attached, reuseProof>>

Layouts == UNION {[1..n -> Identities] : n \in 0..3}

(* _find_row: prefer a matching original pointer. If it moved, exactly one
   matching destination is required. Zero denotes a declined carryover. *)
Destination(rows, p, id) ==
    LET matches == {q \in DOMAIN rows : rows[q] = id}
    IN IF p \in matches THEN p
       ELSE IF Cardinality(matches) = 1 THEN CHOOSE q \in matches : TRUE
       ELSE 0

(* At just the chosen ordinal, a JSON bookmark refers directly to the output.
   A SQLite artifact locator may resolve to either identity, or no target.
   Sampling only that ordinal avoids enumerating irrelevant index entries. *)
Replay(rows, lookup) ==
    /\ phase \in {"partial", "complete"} /\ mark # Missing
    /\ LET original == output.rows[mark.pointer]
           p == Destination(rows, mark.pointer, original.id)
           target == IF p = 0 THEN Missing
                     ELSE IF lookup = "direct" THEN rows[p] ELSE lookup
       IN attached' = IF mark.reference # Missing /\ original = mark.reference
                         /\ target # Missing /\ target = original.id
                      THEN [pointer |-> p, target |-> target]
                      ELSE NoAttachment
    /\ phase' = IF phase = "partial" THEN "replayed-partial" ELSE "replayed-complete"
    /\ replayRows' = rows
    /\ UNCHANGED <<input, request, output, origin, mark, reuseProof>>

CloseReplay ==
    /\ phase \in {"replayed-partial", "replayed-complete"}
    /\ phase' = IF phase = "replayed-partial" THEN "partial" ELSE "complete"
    /\ attached' = NoAttachment /\ replayRows' = <<>>
    /\ UNCHANGED <<input, request, output, origin, mark, reuseProof>>

(* The persisted rows of a partial checkpoint remain available for review. *)
PartialReviewEnabled ==
    IF phase = "partial" THEN
        /\ ENABLED Review(1, TRUE)
        /\ (mark # Missing => ENABLED Replay(<<>>, "direct"))
    ELSE TRUE

Next ==
    \/ \E i \in Inputs, e \in Engines : Start(i, e)
    \/ \E ids \in [Slots -> Identities], ex \in [Slots -> Engines] : Build(ids, ex)
    \/ \E s \in {"complete", "partial"} : Checkpoint(s)
    \/ \E i \in Inputs, e \in Engines, proven \in BOOLEAN : Resume(i, e, proven)
    \/ \E p \in Slots, hasReference \in BOOLEAN : Review(p, hasReference)
    \/ \E rows \in Layouts, lookup \in Identities \cup {Missing, "direct"} :
           Replay(rows, lookup)
    \/ CloseReplay

Spec == Init /\ [][Next]_vars

OutputBoundToOneInput ==
    IF output = Missing THEN phase \in {"new", "building"}
    ELSE /\ output.binding = input /\ origin.input = output.binding
         /\ origin.option = request /\ output.option = request
         /\ reuseProof \in {Missing, TRUE}

RowProvenance ==
    IF output = Missing THEN TRUE
    ELSE \A p \in DOMAIN output.rows : output.rows[p].engine = origin.engines[p]

ReplayPreservesIdentity ==
    IF attached = NoAttachment THEN TRUE
    ELSE /\ mark # Missing /\ mark.reference # Missing
         /\ attached.pointer \in DOMAIN replayRows
         /\ replayRows[attached.pointer] = mark.reviewed
         /\ attached.target = mark.reviewed
=============================================================================
