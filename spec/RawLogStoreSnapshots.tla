---- MODULE RawLogStoreSnapshots ----
\* Complement RawLogStore's physical crash model with a logical replay model.
\* One snapshot, two LBAs, one compaction. Each operation has a unique birth
\* stamp. A cut separates the oldest META segment from the retained suffix.
EXTENDS Integers, Sequences
CONSTANTS MaxOps, SkipDrain, DropHistory
LBAs == 1..2
Empty == [i \in LBAs |-> 0]
Record(kind, lba, stamp) == [kind |-> kind, lba |-> lba, stamp |-> stamp]

VARIABLES journal, staging, phase, cut, copied, live, snap, saved, clock
vars == <<journal, staging, phase, cut, copied, live, snap, saved, clock>>

\* Oracle stores the snapshot image at creation. Replay independently
\* reconstructs it from live mappings and explicitly preserved history.
Init ==
    /\ journal = <<>> /\ staging = <<>> /\ copied = <<>>
    /\ phase = "idle" /\ cut = 0
    /\ live = Empty /\ snap = 0 /\ saved = Empty /\ clock = 0

Stage(r) ==
    /\ clock < MaxOps
    /\ staging' = Append(staging, r)
    /\ clock' = clock + 1
    /\ UNCHANGED <<journal, phase, cut, copied>>

Write(i) ==
    /\ Stage(Record("put", i, clock + 1))
    /\ live' = [live EXCEPT ![i] = clock + 1]
    /\ UNCHANGED <<snap, saved>>

Snapshot ==
    /\ snap = 0
    /\ Stage(Record("snap", 0, clock + 1))
    /\ snap' = clock + 1 /\ saved' = live
    /\ UNCHANGED live

Delete ==
    /\ snap > 0
    /\ Stage(Record("delete", 0, clock + 1))
    /\ snap' = -1 /\ saved' = Empty
    /\ UNCHANGED live

Flush ==
    /\ phase \in {"idle", "done"} /\ staging # <<>>
    /\ journal' = journal \o staging /\ staging' = <<>>
    /\ UNCHANGED <<phase, cut, copied, live, snap, saved, clock>>

Start ==
    /\ phase = "idle"
    /\ \E n \in 1..(Len(journal)-1) : cut' = n
    /\ phase' = "reading"
    /\ UNCHANGED <<journal, staging, copied, live, snap, saved, clock>>

\* Dirty writers may race the segment read. The filter uses the current
\* mapping only after its changes have reached the durable journal.
Keep(r) ==
    IF r.kind = "snap" THEN IF snap > 0 THEN <<r>> ELSE <<>>
    ELSE IF r.kind = "delete" THEN <<>>
    ELSE IF live[r.lba] = r.stamp THEN <<Record("live", r.lba, r.stamp)>>
    ELSE IF ~DropHistory /\ saved[r.lba] = r.stamp
         THEN <<Record("hist", r.lba, r.stamp)>> ELSE <<>>

RECURSIVE Filter(_)
Filter(s) == IF s = <<>> THEN <<>> ELSE Keep(Head(s)) \o Filter(Tail(s))

Copy ==
    /\ phase = "reading"
    /\ journal' = IF SkipDrain THEN journal ELSE journal \o staging
    /\ staging' = IF SkipDrain THEN staging ELSE <<>>
    /\ copied' = Filter(SubSeq(journal, 1, cut))
    /\ phase' = "copied"
    /\ UNCHANGED <<cut, live, snap, saved, clock>>

Publish ==
    /\ phase = "copied"
    /\ journal' = SubSeq(journal, cut + 1, Len(journal)) \o copied
    /\ phase' = "done"
    /\ UNCHANGED <<staging, cut, copied, live, snap, saved, clock>>

Next == (\E i \in LBAs : Write(i)) \/ Snapshot \/ Delete \/ Flush
        \/ Start \/ Copy \/ Publish \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars

\* A compacted SNAP_CREATE can follow newer PUTs. A newer birth cannot
\* supply the snapshot, even if its record precedes SNAP_CREATE on disk.
Apply(m, r) ==
    IF r.kind = "snap" THEN [m EXCEPT !.gen = r.stamp]
    ELSE IF r.kind = "delete" THEN [m EXCEPT !.gen = 0, !.hist = Empty]
    ELSE IF r.kind = "hist" THEN [m EXCEPT !.hist[r.lba] = r.stamp]
    ELSE LET old == m.current[r.lba]
             retain == r.kind = "put" /\ old > 0 /\ old < m.gen
         IN [m EXCEPT !.current[r.lba] = r.stamp,
                      !.hist[r.lba] = IF retain THEN old ELSE @]

RECURSIVE Replay(_)
Replay(s) ==
    IF s = <<>> THEN [current |-> Empty, hist |-> Empty, gen |-> 0]
    ELSE Apply(Replay(SubSeq(s, 1, Len(s)-1)), s[Len(s)])

View(m) ==
    [current |-> m.current, gen |-> m.gen,
     image |-> [i \in LBAs |-> IF m.current[i] < m.gen THEN m.current[i]
                               ELSE IF m.gen > 0 THEN m.hist[i] ELSE 0]]

\* Check both superblock choices at a crash, including the window in
\* which the new records are durable but the old tail remains selected.
CrashReplay ==
    phase = "copied" =>
        LET old == View(Replay(journal))
            suffix == SubSeq(journal, cut + 1, Len(journal))
        IN /\ View(Replay(journal \o copied)) = old
           /\ View(Replay(suffix \o copied)) = old

ReadBack ==
    staging = <<>> =>
        View(Replay(journal)) =
            [current |-> live, gen |-> IF snap > 0 THEN snap ELSE 0, image |-> saved]
====
