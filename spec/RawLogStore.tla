---- MODULE RawLogStore ----
\* Bounded safety model of one object. Payload IDs survive sequence rollback.
\* The model covers coalescing, non-fsync submissions, group commit, partial
\* crash persistence, journal replay, allocation, quarantine, and compaction.
\* SAFE_VARIANT requires durable journal proof before release and barriers recovery.
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
    LbaCount,
    PbaCount,
    MaxOps,
    MaxLsn,
    MaxCompactions,
    SAFE_VARIANT,
    BUG_EARLY_FREE,
    BUG_SKIP_FENCE

ASSUME
    /\ LbaCount \in Nat /\ LbaCount > 0
    /\ PbaCount \in Nat /\ PbaCount >= LbaCount
    /\ MaxOps \in Nat /\ MaxOps > 0
    /\ MaxLsn \in Nat /\ MaxLsn > MaxOps
    /\ MaxCompactions \in Nat
    /\ SAFE_VARIANT \in BOOLEAN
    /\ BUG_EARLY_FREE \in BOOLEAN
    /\ BUG_SKIP_FENCE \in BOOLEAN

LBAs == 0 .. LbaCount - 1
PBAs == 0 .. PbaCount - 1
NoPBA == PbaCount
NoPending == MaxOps + 1
UnassignedLsn == MaxLsn + 1

ZeroModel == [lba \in LBAs |-> 0]
EmptyLive == [lba \in LBAs |-> NoPBA]
EmptyPending == [pba \in PBAs |-> NoPending]
EmptyReplay ==
    [live |-> EmptyLive,
     model |-> ZeroModel,
     seqs |-> [lba \in LBAs |-> 0],
     seq |-> 0,
     count |-> 0]
NoBatch == [lsn |-> 0, durableBefore |-> 0, epoch |-> 0, records |-> <<>>]

VARIABLES
    writes,
    live,
    disk,
    durableDisk,
    staging,
    flushing,
    log,
    logHead,
    durableLogLen,
    pendingData,
    nextLsn,
    durableLsn,
    epoch,
    free,
    quarantine,
    waveOpen,
    waveTarget,
    nextSeq,
    stateHistory,
    ackedSeq,
    crashed,
    recovered,
    recoveredSeq,
    recoveredModel,
    requiredSeq,
    compacting,
    compactionReady,
    sbPending,
    compactBatch,
    compactions

StateAt(seq) == stateHistory[seq + 1]
PendingPBAs == {pba \in PBAs : pendingData[pba] # NoPending}
ReferencedBy(liveMap) == {liveMap[lba] : lba \in LBAs} \ {NoPBA}

RECURSIVE ApplyPending(_, _)
ApplyPending(pending, records) ==
    IF records = <<>> THEN pending
    ELSE
        LET record == Head(records)
        IN ApplyPending(
            [pending EXCEPT ![record.pba] = record.value], Tail(records))

RECURSIVE ApplyRecords(_, _)
ApplyRecords(records, current) ==
    IF records = <<>> THEN current
    ELSE
        LET record == Head(records)
            next ==
                [current EXCEPT
                    !.live = [current.live EXCEPT ![record.lba] = record.pba],
                    !.model = [current.model EXCEPT ![record.lba] = record.value],
                    !.seqs = [current.seqs EXCEPT ![record.lba] = record.seq],
                    !.seq = IF record.seq > current.seq
                             THEN record.seq ELSE current.seq]
        IN ApplyRecords(Tail(records), next)

RECURSIVE Overlay(_, _)
Overlay(records, model) ==
    IF records = <<>> THEN model
    ELSE
        LET record == Head(records)
        IN Overlay(
            Tail(records),
            [model EXCEPT ![record.lba] = record.value])

PhysicalModel(liveMap, diskMap) ==
    [lba \in LBAs |->
        IF liveMap[lba] = NoPBA THEN 0 ELSE diskMap[liveMap[lba]]]

CurrentModel == Overlay(staging, PhysicalModel(live, disk))

BatchDataOk(records, diskMap) ==
    \A i \in DOMAIN records : diskMap[records[i].pba] = records[i].value

ActiveLog == SubSeq(log, 1, logHead)

WriteSlot(s, pos, val) ==
    IF pos <= Len(s) THEN [s EXCEPT ![pos] = val]
    ELSE Append(s, val)

RECURSIVE MaxEpoch(_)
MaxEpoch(batches) ==
    IF batches = <<>> THEN 0
    ELSE
        LET rest == MaxEpoch(Tail(batches))
            cur == Head(batches).epoch
        IN IF cur > rest THEN cur ELSE rest

RECURSIVE ValidPrefixLoop(_, _, _, _, _)
ValidPrefixLoop(batches, expectedLsn, curEpoch, lastBarrier, haveEpoch) ==
    IF batches = <<>> THEN <<>>
    ELSE
        LET batch == Head(batches)
            isBarrier == batch.records = <<>>
            lsnOk == batch.lsn = expectedLsn
            fenceOk ==
                BUG_SKIP_FENCE
                \/ /\ (~haveEpoch \/ batch.epoch >= curEpoch)
                   /\ (~haveEpoch \/ batch.epoch = curEpoch \/ isBarrier)
                   /\ batch.durableBefore >= lastBarrier
            nextEpoch == IF ~haveEpoch \/ batch.epoch > curEpoch
                         THEN batch.epoch ELSE curEpoch
            nextBarrier == IF isBarrier THEN batch.lsn ELSE lastBarrier
        IN IF lsnOk /\ fenceOk
           THEN <<batch>> \o ValidPrefixLoop(
               Tail(batches), expectedLsn + 1, nextEpoch, nextBarrier, TRUE)
           ELSE <<>>

ValidPrefix(batches) ==
    IF batches = <<>> THEN <<>>
    ELSE ValidPrefixLoop(batches, batches[1].lsn, 0, 0, FALSE)

RECURSIVE RecoverLoop(_, _, _, _)
RecoverLoop(batches, diskMap, provenDurable, current) ==
    IF batches = <<>> THEN current
    ELSE
        LET batch == Head(batches)
            valid ==
                batch.lsn <= provenDurable
                \/ BatchDataOk(batch.records, diskMap)
            next == ApplyRecords(batch.records, current)
        IN IF valid
           THEN RecoverLoop(
               Tail(batches), diskMap, provenDurable,
               [next EXCEPT !.count = current.count + 1])
           ELSE current

ProvenDurable(batches) ==
    IF batches = <<>> THEN 0 ELSE batches[Len(batches)].durableBefore

Recover(batches, diskMap) ==
    LET prefix == ValidPrefix(batches)
    IN RecoverLoop(prefix, diskMap, ProvenDurable(prefix), EmptyReplay)

RECURSIVE BuildCompactRecords(_, _)
BuildCompactRecords(lba, current) ==
    IF lba = LbaCount THEN <<>>
    ELSE
        LET rest == BuildCompactRecords(lba + 1, current)
        IN IF current.live[lba] = NoPBA THEN rest
           ELSE
               <<[lba |-> lba,
                  pba |-> current.live[lba],
                  value |-> current.model[lba],
                  seq |-> current.seqs[lba],
                  old |-> NoPBA]>> \o rest

OldPBAs(records) ==
    {records[i].old : i \in DOMAIN records} \ {NoPBA}

AssignQuarantine(entries, records, lsn) ==
    {[pba |-> entry.pba,
      after |-> IF entry.after = UnassignedLsn /\ entry.pba \in OldPBAs(records)
                THEN lsn ELSE entry.after]
     : entry \in entries}

RECURSIVE MaxDurableBefore(_)
MaxDurableBefore(batches) ==
    IF batches = <<>> THEN 0
    ELSE
        LET rest == MaxDurableBefore(Tail(batches))
            current == Head(batches).durableBefore
        IN IF current > rest THEN current ELSE rest

ReadyToFree(entry, lsn, batches) ==
    IF SAFE_VARIANT
    THEN entry.after <= MaxDurableBefore(batches)
    ELSE entry.after <= lsn

RetiredPBAs(entries, lsn, batches) ==
    {entry.pba : entry \in {entry \in entries : ReadyToFree(entry, lsn, batches)}}

RetainedQuarantine(entries, lsn, batches) ==
    {entry \in entries : ~ReadyToFree(entry, lsn, batches)}

PersistedDisk(base, pending, keep) ==
    [pba \in PBAs |-> IF pba \in keep THEN pending[pba] ELSE base[pba]]

vars ==
    <<writes, live, disk, durableDisk, staging, flushing, log, logHead,
      durableLogLen, pendingData, nextLsn, durableLsn, epoch, free, quarantine,
      waveOpen, waveTarget, nextSeq, stateHistory, ackedSeq, crashed, recovered,
      recoveredSeq, recoveredModel, requiredSeq, compacting, compactionReady,
      sbPending, compactBatch, compactions>>

Init ==
    /\ writes = 0
    /\ live = EmptyLive
    /\ disk = [pba \in PBAs |-> 0]
    /\ durableDisk = disk
    /\ staging = <<>>
    /\ flushing = <<>>
    /\ log = <<>>
    /\ logHead = 0
    /\ durableLogLen = 0
    /\ pendingData = EmptyPending
    /\ nextLsn = 1
    /\ durableLsn = 0
    /\ epoch = 0
    /\ free = PBAs
    /\ quarantine = {}
    /\ waveOpen = FALSE
    /\ waveTarget = 0
    /\ nextSeq = 0
    /\ stateHistory = <<ZeroModel>>
    /\ ackedSeq = 0
    /\ crashed = FALSE
    /\ recovered = FALSE
    /\ recoveredSeq = 0
    /\ recoveredModel = ZeroModel
    /\ requiredSeq = 0
    /\ compacting = FALSE
    /\ compactionReady = FALSE
    /\ sbPending = FALSE
    /\ compactBatch = NoBatch
    /\ compactions = 0

Write(lba, pba) ==
    /\ ~crashed
    /\ writes < MaxOps
    /\ pba \in free
    /\ live[lba] # pba
    /\ ~\E i \in DOMAIN staging : staging[i].lba = lba
    /\ LET seq == nextSeq + 1
           old == live[lba]
           record ==
               [lba |-> lba, pba |-> pba, value |-> writes + 1, seq |-> seq,
                old |-> old]
           newModel == [StateAt(nextSeq) EXCEPT ![lba] = writes + 1]
       IN
           /\ live' = [live EXCEPT ![lba] = pba]
           /\ staging' = Append(staging, record)
           /\ free' = free \ {pba}
           /\ quarantine' =
               IF old = NoPBA THEN quarantine
               ELSE quarantine \cup {[pba |-> old, after |-> UnassignedLsn]}
           /\ nextSeq' = seq
           /\ stateHistory' = Append(stateHistory, newModel)
    /\ UNCHANGED <<
        disk, durableDisk, flushing, log, logHead, durableLogLen, pendingData,
        nextLsn, durableLsn, epoch, waveOpen, waveTarget, ackedSeq, crashed,
        recovered, recoveredSeq, recoveredModel, requiredSeq, compacting,
        compactionReady, sbPending, compactBatch, compactions>>

CoalesceWrite(lba) ==
    /\ ~crashed
    /\ writes < MaxOps
    /\ \E i \in DOMAIN staging :
        /\ staging[i].lba = lba
        /\ LET seq == nextSeq + 1
               newModel == [StateAt(nextSeq) EXCEPT ![lba] = writes + 1]
           IN
               /\ staging' =
                   [staging EXCEPT ![i].value = writes + 1, ![i].seq = seq]
               /\ nextSeq' = seq
               /\ stateHistory' = Append(stateHistory, newModel)
    /\ UNCHANGED <<
        live, disk, durableDisk, flushing, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, free, quarantine, waveOpen,
        waveTarget, ackedSeq, crashed, recovered, recoveredSeq, recoveredModel,
        requiredSeq, compacting, compactionReady, sbPending, compactBatch,
        compactions>>

StartWave ==
    /\ ~crashed
    /\ ~compacting
    /\ ~waveOpen
    /\ staging # <<>>
    /\ nextLsn < MaxLsn
    /\ LET records == staging
           batch ==
               [lsn |-> nextLsn, durableBefore |-> durableLsn, epoch |-> epoch,
                records |-> records]
       IN
           /\ disk' = ApplyPending(disk, records)
           /\ pendingData' = ApplyPending(pendingData, records)
           /\ flushing' = records
           /\ staging' = <<>>
           /\ log' = WriteSlot(log, logHead + 1, batch)
           /\ logHead' = logHead + 1
           /\ nextLsn' = nextLsn + 1
           /\ quarantine' = AssignQuarantine(quarantine, records, nextLsn)
           /\ waveOpen' = TRUE
           /\ waveTarget' = nextSeq
    /\ UNCHANGED <<
        live, durableDisk, durableLogLen, durableLsn, epoch, free, nextSeq,
        stateHistory, ackedSeq, crashed, recovered, recoveredSeq,
        recoveredModel, requiredSeq, compacting, compactionReady, sbPending,
        compactBatch, compactions>>

CompleteWithoutFsync ==
    /\ ~crashed
    /\ waveOpen
    /\ flushing' = <<>>
    /\ waveOpen' = FALSE
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, free, quarantine, waveTarget,
        nextSeq, stateHistory, ackedSeq, crashed, recovered, recoveredSeq,
        recoveredModel, requiredSeq, compacting, compactionReady, sbPending,
        compactBatch, compactions>>

FsyncWave ==
    /\ ~crashed
    /\ waveOpen
    /\ durableDisk' = PersistedDisk(durableDisk, pendingData, PendingPBAs)
    /\ pendingData' = EmptyPending
    /\ durableLogLen' = logHead
    /\ durableLsn' = nextLsn - 1
    /\ free' = free \cup RetiredPBAs(quarantine, nextLsn - 1, ActiveLog)
    /\ quarantine' = RetainedQuarantine(quarantine, nextLsn - 1, ActiveLog)
    /\ flushing' = <<>>
    /\ waveOpen' = FALSE
    /\ ackedSeq' = waveTarget
    /\ UNCHANGED <<
        live, disk, staging, log, logHead, nextLsn, epoch, waveTarget, nextSeq,
        stateHistory, crashed, recovered, recoveredSeq, recoveredModel,
        requiredSeq, compacting, compactionReady, sbPending, compactBatch,
        compactions>>

FsyncEmpty ==
    /\ ~crashed
    /\ ~compacting
    /\ ~waveOpen
    /\ staging = <<>>
    /\ LET barrier == SAFE_VARIANT /\ quarantine # {} /\ nextLsn < MaxLsn
           proof ==
               [lsn |-> nextLsn, durableBefore |-> durableLsn, epoch |-> epoch,
                records |-> <<>>]
           nextHead == IF barrier THEN logHead + 1 ELSE logHead
           nextLog == IF barrier THEN WriteSlot(log, nextHead, proof) ELSE log
           nextActive == SubSeq(nextLog, 1, nextHead)
       IN /\ durableLogLen < logHead \/ barrier
          /\ log' = nextLog
          /\ logHead' = nextHead
          /\ nextLsn' = IF barrier THEN nextLsn + 1 ELSE nextLsn
          /\ durableLogLen' = nextHead
          /\ durableLsn' = (IF barrier THEN nextLsn ELSE nextLsn - 1)
          /\ free' = free \cup RetiredPBAs(quarantine, durableLsn', nextActive)
          /\ quarantine' =
              RetainedQuarantine(quarantine, durableLsn', nextActive)
    /\ durableDisk' = PersistedDisk(durableDisk, pendingData, PendingPBAs)
    /\ pendingData' = EmptyPending
    /\ ackedSeq' = nextSeq
    /\ UNCHANGED <<
        live, disk, staging, flushing, epoch, waveOpen, waveTarget,
        nextSeq, stateHistory, crashed, recovered, recoveredSeq,
        recoveredModel, requiredSeq, compacting, compactionReady, sbPending,
        compactBatch, compactions>>

StartCompaction ==
    /\ ~crashed
    /\ ~compacting
    /\ ~waveOpen
    /\ compactions < MaxCompactions
    /\ nextLsn < MaxLsn
    /\ durableLogLen = logHead
    /\ PendingPBAs = {}
    /\ staging = <<>>
    /\ ackedSeq = nextSeq
    /\ nextSeq > 0
    /\ LET current == Recover(ActiveLog, disk)
           batch ==
               [lsn |-> nextLsn, durableBefore |-> durableLsn, epoch |-> epoch,
                records |-> BuildCompactRecords(0, current)]
       IN
           /\ compacting' = TRUE
           /\ compactBatch' = batch
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, flushing, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, free, quarantine, waveOpen,
        waveTarget, nextSeq, stateHistory, ackedSeq, crashed, recovered,
        recoveredSeq, recoveredModel, requiredSeq, compactionReady, sbPending,
        compactions>>

CompactMetadataFsync ==
    /\ ~crashed
    /\ compacting
    /\ ~compactionReady
    /\ compactionReady' = TRUE
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, flushing, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, free, quarantine, waveOpen,
        waveTarget, nextSeq, stateHistory, ackedSeq, crashed, recovered,
        recoveredSeq, recoveredModel, requiredSeq, compacting, sbPending,
        compactBatch, compactions>>

WriteNewSuperblock ==
    /\ ~crashed
    /\ compacting
    /\ compactionReady
    /\ ~sbPending
    /\ sbPending' = TRUE
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, flushing, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, free, quarantine, waveOpen,
        waveTarget, nextSeq, stateHistory, ackedSeq, crashed, recovered,
        recoveredSeq, recoveredModel, requiredSeq, compacting, compactionReady,
        compactBatch, compactions>>

FinishCompaction ==
    /\ ~crashed
    /\ compacting
    /\ compactionReady
    /\ sbPending
    /\ log' = <<compactBatch>>
    /\ logHead' = 1
    /\ durableLogLen' = 1
    /\ durableLsn' = compactBatch.lsn
    /\ nextLsn' = compactBatch.lsn + 1
    /\ compacting' = FALSE
    /\ compactionReady' = FALSE
    /\ sbPending' = FALSE
    /\ compactBatch' = NoBatch
    /\ compactions' = compactions + 1
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, flushing, pendingData, epoch, free,
        quarantine, waveOpen, waveTarget, nextSeq, stateHistory, ackedSeq,
        crashed, recovered, recoveredSeq, recoveredModel, requiredSeq>>

Crash ==
    /\ ~crashed
    /\ \E keep \in SUBSET PendingPBAs,
          metaLen \in durableLogLen .. logHead,
          useNew \in BOOLEAN :
        LET newDisk == PersistedDisk(durableDisk, pendingData, keep)
            selectNew == compacting /\ compactionReady /\ sbPending /\ useNew
            suffix ==
                IF metaLen = logHead /\ logHead < Len(log)
                THEN SubSeq(log, logHead + 1, Len(log))
                ELSE <<>>
        IN
            /\ disk' = newDisk
            /\ durableDisk' = newDisk
            /\ log' = IF selectNew THEN <<compactBatch>>
                      ELSE SubSeq(log, 1, metaLen) \o suffix
            /\ logHead' = IF selectNew THEN 1 ELSE metaLen
            /\ durableLogLen' = IF selectNew THEN 1 ELSE metaLen
            /\ pendingData' = EmptyPending
            /\ staging' = <<>>
            /\ flushing' = <<>>
            /\ waveOpen' = FALSE
            /\ crashed' = TRUE
            /\ recovered' = FALSE
            /\ requiredSeq' = ackedSeq
    /\ UNCHANGED <<
        live, nextLsn, durableLsn, epoch, free, quarantine, waveTarget, nextSeq,
        stateHistory, ackedSeq, recoveredSeq, recoveredModel, compacting,
        compactionReady, sbPending, compactBatch, compactions>>

\* Overwriting only slot result.count + 1 with a recovery barrier retains any
\* surviving physical suffix beyond it. A subsequent crash immediately after
\* recovery replays that physical log, testing barrier epoch fencing.
RecoverStore ==
    /\ crashed
    /\ LET result == Recover(log, disk)
           appliedLog == SubSeq(log, 1, result.count)
           lastLsn == IF result.count = 0 THEN 0 ELSE appliedLog[result.count].lsn
           curEp == IF result.count = 0 THEN 0 ELSE appliedLog[result.count].epoch
           nextEp == MaxEpoch(log) + 1
           useCheckpoint ==
               SAFE_VARIANT /\ Len(log) > 0 /\ lastLsn + 2 <= MaxLsn
               /\ nextEp <= MaxLsn
           checkpoint ==
               [lsn |-> lastLsn + 1, durableBefore |-> lastLsn,
                epoch |-> nextEp, records |-> <<>>]
           nextLog ==
               IF useCheckpoint
               THEN WriteSlot(log, result.count + 1, checkpoint)
               ELSE log
           nextHead == result.count + IF useCheckpoint THEN 1 ELSE 0
           legalSeq == result.seq < Len(stateHistory)
       IN
           /\ live' = result.live
           /\ free' = PBAs \ ReferencedBy(result.live)
           /\ quarantine' = {}
           /\ log' = nextLog
           /\ logHead' = nextHead
           /\ durableLogLen' = nextHead
           /\ durableLsn' = IF useCheckpoint THEN checkpoint.lsn ELSE lastLsn
           /\ nextLsn' = IF useCheckpoint THEN checkpoint.lsn + 1 ELSE lastLsn + 1
           /\ epoch' = IF useCheckpoint THEN nextEp ELSE curEp
           /\ crashed' = FALSE
           /\ recovered' = TRUE
           /\ recoveredSeq' = result.seq
           /\ recoveredModel' = result.model
           /\ nextSeq' = IF legalSeq THEN result.seq ELSE nextSeq
           /\ stateHistory' =
               IF legalSeq THEN SubSeq(stateHistory, 1, result.seq + 1)
               ELSE stateHistory
           /\ ackedSeq' = IF legalSeq THEN result.seq ELSE ackedSeq
           /\ compacting' = FALSE
           /\ compactionReady' = FALSE
           /\ sbPending' = FALSE
           /\ compactBatch' = NoBatch
    /\ UNCHANGED <<
        disk, durableDisk, staging, flushing, pendingData, waveOpen,
        waveTarget, requiredSeq, compactions>>

BuggyEarlyFree ==
    /\ BUG_EARLY_FREE
    /\ ~crashed
    /\ durableLogLen < logHead
    /\ quarantine # {}
    /\ free' = free \cup {entry.pba : entry \in quarantine}
    /\ quarantine' = {}
    /\ UNCHANGED <<
        live, disk, durableDisk, staging, flushing, log, logHead, durableLogLen,
        pendingData, nextLsn, durableLsn, epoch, waveOpen, waveTarget, nextSeq,
        stateHistory, ackedSeq, crashed, recovered, recoveredSeq, recoveredModel,
        requiredSeq, compacting, compactionReady, sbPending, compactBatch,
        compactions>>

Terminal ==
    /\ ~crashed
    /\ writes = MaxOps
    /\ ~waveOpen
    /\ ~compacting
    /\ UNCHANGED vars

Step ==
    \/ \E lba \in LBAs, pba \in PBAs : Write(lba, pba)
    \/ \E lba \in LBAs : CoalesceWrite(lba)
    \/ StartWave
    \/ CompleteWithoutFsync
    \/ FsyncWave
    \/ FsyncEmpty
    \/ StartCompaction
    \/ CompactMetadataFsync
    \/ WriteNewSuperblock
    \/ FinishCompaction
    \/ Crash
    \/ RecoverStore
    \/ BuggyEarlyFree
    \/ Terminal

Next ==
    /\ Step
    /\ writes' = IF nextSeq' > nextSeq THEN writes + 1 ELSE writes

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ live \in [LBAs -> PBAs \cup {NoPBA}]
    /\ disk \in [PBAs -> 0 .. MaxOps]
    /\ durableDisk \in [PBAs -> 0 .. MaxOps]
    /\ pendingData \in [PBAs -> 0 .. NoPending]
    /\ logHead \in 0 .. Len(log)
    /\ nextLsn \in 1 .. MaxLsn
    /\ durableLsn \in 0 .. MaxLsn
    /\ epoch \in 0 .. MaxLsn
    /\ free \subseteq PBAs
    /\ nextSeq \in 0 .. MaxOps
    /\ stateHistory \in Seq([LBAs -> 0 .. MaxOps])
    /\ ackedSeq \in 0 .. MaxOps
    /\ crashed \in BOOLEAN
    /\ recovered \in BOOLEAN
    /\ recoveredSeq \in 0 .. MaxOps
    /\ recoveredModel \in [LBAs -> 0 .. MaxOps]
    /\ requiredSeq \in 0 .. MaxOps
    /\ compacting \in BOOLEAN
    /\ compactionReady \in BOOLEAN
    /\ sbPending \in BOOLEAN
    /\ compactions \in 0 .. MaxCompactions

ReadCorrectness ==
    ~crashed => CurrentModel = StateAt(nextSeq)

RecoveryLegal ==
    recovered =>
        /\ recoveredSeq >= requiredSeq
        /\ recoveredSeq <= nextSeq
        /\ recoveredSeq < Len(stateHistory)
        /\ recoveredModel = StateAt(recoveredSeq)

NoLiveAlias ==
    ~crashed =>
        \A left \in LBAs, right \in LBAs :
            (left # right /\ live[left] # NoPBA /\ live[right] # NoPBA)
            => live[left] # live[right]

NoFreeAlias ==
    ~crashed =>
        /\ free \cap ReferencedBy(live) = {}
        /\ \A entry \in quarantine : entry.pba \notin free

====
