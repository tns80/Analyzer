# No-target proof attempt history

All runs are isolated TEST_SEAM/raw private pipe; target attach and acceptance NOT_RUN throughout. No previous evidence removed/rewritten. Current final reproducible source/build/test snapshot is run-05.

- Root initial manifest/build logs: test host compile failed because Json alias was not in scope. Fixed the TEST_ONLY source alias; no target session.
- run-02: assumed zero added ACK delay would finish120packets within3s; actual SAME host/pump remained about32ms per ACK and only five operations progressed. The assertion failure and raw FAIL criterion are preserved. Revised the test to measure and retain that outcome rather than presume speed; no mandatory criterion relaxed.
- run-03: native preparation/result publication correctly measured, but the raw workload's control-poll marker was set during describe, before prepare. Added a test-workload prepared flag; production pump/engine unchanged. Preserved old marker/failed assertion.
- run-04:9expected-mechanism/negative cases PASS with current worker watchdogs. Host teardown was observation, not3s product cleanup acceptance.
- run-05: final9cases PASS after also applying the SAME host absolute stop+3s deadline, directly checking one-frame ACK, and capturing SAME bounded INTERNAL marker manager-close/deinit. Queue/protocol failures and incomplete cleanup are expected observations, not product PASS. Experimental complete-cleanup criterion FAIL; completeTR028RepairCandidate NO.

Collector receive/exit waits after an expected no-target failure only recover this unit's teardown report; they are explicitly not an extended product cleanup budget. Native/host2s/10s/3s policies were not relaxed. Controlled2300ms own-context block is fixture stimulus for the actual2s native cancellation helper, not a proposed longer attempt.
