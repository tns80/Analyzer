WP-D BLOCKED
Analyzer V0.4 NOT COMPLETE

## Harness Correction 02

```json
{
  "originalFailurePreserved": true,
  "originalReportSha256": "4228935a614da0da1ab69f93755efc3b1e60fb752a97327eaef0c3930d42948a",
  "originalLogSha256": "79db82273ce518e9170838af0b9c21137d36bc3ed92e0414a6a6224882b2ba3d",
  "correction01Preserved": true,
  "exactChange": {
    "correction": 2,
    "exactFileChanged": "wp-d-evidence/build-test-only.cmd",
    "exactLinkInputAdded": "wp-d-evidence/harness-bin/m1_run_cli.obj",
    "sourceDefinition": "src/m1_run_cli.cpp compiled directly /c with unchanged frozen source",
    "sourceSha256": "b45d26d09a76a7fe1110ecde36c09b1ef95858f1e206314dbf5bbf2bab414f76",
    "buildScriptBeforeSha256": "e23c4fc9afe4f9b85aaef77cede04008d18c0016f5cc1be2527c44905751812c",
    "buildScriptAfterSha256": "a4e511416c8ad60e004c3bcd6d2886aa8ea1be329288e568488c9a2d1212e8c3",
    "whyHarnessOnly": "only separate acceptance executable receives extra object; no production CMake/runtime targets touched",
    "productionSourceChanged": "NO",
    "productionBinaryChanged": "NO",
    "acceptanceSemanticsChanged": "NO",
    "DetoursChanged": "NO",
    "harnessSourceChanged": "NO",
    "build02": "NOT_RUN at correction recording",
    "thirdCorrection": "NOT_AUTHORIZED",
    "M1FixBudget": "1/2 unchanged"
  },
  "build02": {
    "exit": 0,
    "result": "PASS",
    "logSha256": "97753c9e019b6b1f6772d16f99f939eedffe161a2e89974d05d98f765ba1fbba",
    "productionHashesUnchanged": true,
    "production": [
      {
        "path": "wp-d-evidence/final-release/analyzer.exe",
        "sha256": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058"
      },
      {
        "path": "wp-d-evidence/final-release/analyzer-m1-instrumentation.dll",
        "sha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5"
      },
      {
        "path": "wp-d-evidence/final-release/trace_report_validate.exe",
        "sha256": "c65c409b88e15e29ca373059c372b626ad1785b8898f1365dbdc9c35fecc490b"
      }
    ],
    "detoursLibHash": "693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842",
    "buildRuns": 1,
    "formalRuntime": 0,
    "productionRebuilt": false,
    "M1FixBudget": "1/2 unchanged"
  }
}
```

Only one build-02 was executed. Production hashes unchanged. No third A07 pre-acceptance harness correction or M1 Fix Round 2. Later A03 input-preparation checker failed before its third validator command; no automatic checker repair or re-execution.

## 1. Start identity

```json
{
  "branch": "codex/v04-wpb-m1",
  "WP-Ccheckpoint": "4d7a2aa684750e87b782d93019d3d31305505bd1",
  "tree": "f6f03280eef1b5152b124e7d01d043e14359047a",
  "parent": "dab30a3b14f1c30191d962554315e4c4dc641578",
  "oldNineRecords": [
    {
      "path": "WP_B_M1_CHECKPOINT_REPORT.md",
      "bytes": 3558,
      "sha256": "eefb307b6fa8ff913da156a7238496a385b0e7f3634f4fe2233830d3e83fe5de",
      "classification": "historical intentionally excluded"
    },
    {
      "path": "wp-b-evidence/candidate1/prelaunch-missing-dll/analyzer.exe",
      "bytes": 798720,
      "sha256": "31b928ec20391d4f66f5f88ae7f1f3a01953a4fa1c8a6d362eed0fab40f4d1e0",
      "classification": "historical intentionally excluded"
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/CHECKPOINT_COMMIT.log",
      "bytes": 30450,
      "sha256": "b2bc8a30b5db0fdc2e8fe405172d31bcff2cae3b772bf988a3f166fce14f5d19",
      "classification": "historical intentionally excluded"
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/POST_COMMIT_RESULT.json",
      "bytes": 3337,
      "sha256": "8ed52d195f1927b00cbf3f0988500536860931c368591c8d0cd4429b6554d046",
      "classification": "historical intentionally excluded"
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/PRE_COMMIT_STAGED_AUDIT.json",
      "bytes": 102717,
      "sha256": "32094ee265aee1cb7bec82eb3b02490181b467db0e741d14a7f7fee10ac67231",
      "classification": "historical intentionally excluded"
    },
    {
      "path": "WP_C_CHECKPOINT_REPORT.md",
      "bytes": 8136,
      "sha256": "953d71e6d90a5a46a16806a85e665f3527f11f3fba249dc690202cce685d8851",
      "classification": "checkpoint-after audit record"
    },
    {
      "path": "wp-c-checkpoint-evidence/PRE_COMMIT_STAGED_AUDIT.json",
      "bytes": 83953,
      "sha256": "bb9486e26ac2d962153d8b90d1af110bb6ec52bd3cb8fb2c637e26614040062a",
      "classification": "checkpoint-after audit record"
    },
    {
      "path": "wp-c-checkpoint-evidence/CHECKPOINT_COMMIT.log",
      "bytes": 16836,
      "sha256": "bd49c3eea7a8ddc46b8ad357b458888709fc116fcd32557c075d3b87eec1704b",
      "classification": "checkpoint-after audit record"
    },
    {
      "path": "wp-c-checkpoint-evidence/POST_COMMIT_RESULT.json",
      "bytes": 6067,
      "sha256": "467b97754e03f4fe10471a92bcecf7bf27f77dc654027ba84d2992b4c614147c",
      "classification": "checkpoint-after audit record"
    }
  ],
  "historyHashes": "MATCH 676 old WP-A/B/C/checkpoint records; old WP-D BLOCKED report/log/Correction01 unchanged"
}
```

## 2. Final production candidate

```json
{
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "productionRebuilt": false,
  "artifactReuse": "byte-for-byte from committed WP-C snapshot",
  "profile": "v04-win32-tz-1",
  "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
  "sourceCommit": "4d7a2aa684750e87b782d93019d3d31305505bd1",
  "sourceTree": "f6f03280eef1b5152b124e7d01d043e14359047a",
  "binaries": [
    {
      "path": "wp-d-evidence/final-release/analyzer.exe",
      "bytes": 799232,
      "sha256": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/analyzer.exe"
    },
    {
      "path": "wp-d-evidence/final-release/analyzer-m1-instrumentation.dll",
      "bytes": 148480,
      "sha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/analyzer-m1-instrumentation.dll"
    },
    {
      "path": "wp-d-evidence/final-release/trace_report_validate.exe",
      "bytes": 616448,
      "sha256": "c65c409b88e15e29ca373059c372b626ad1785b8898f1365dbdc9c35fecc490b",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/trace_report_validate.exe"
    }
  ],
  "schema": {
    "path": "schema/report-revision6.schema.json",
    "bytes": 80732,
    "sha256": "80c4662ad18f3556cde1ad1c8f9154bac9c819f28ee1af0d6672d14da8ffa811"
  }
}
```

Reuse from committed WP-C frozen bytes; no new production identity.

## 3. Production rebuilt

NO. Test-only harness/fixture build-02 PASS; production Analyzer/DLL/validator/Detours not rebuilt.

## 4. A01-A15 table

| ID | Status | Proof type | Source |
|---|---|---|---|
| A01 | PASS | reused accepted WP-B/C | "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json" |
| A02 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A02/RESULT.json" |
| A03 | NOT_RUN | NOT_RUN final / pre-package checker BLOCKED | [] |
| A04 | PASS | new component/runtime or current WP-D evidence reuse | ["wp-d-evidence/acceptance/A04-zero/RESULT.json", "wp-d-evidence/acceptance/A04-early/RESULT.json"] |
| A05 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A05/RESULT.json" |
| A06 | PASS | reused accepted WP-B/C | "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json" |
| A07 | PASS | new component/runtime or current WP-D evidence reuse | [{"record": "wp-d-evidence/acceptance/A07-missing/RESULT.json", "sha256": "c986132ddd7a7610b73330e058cef199365f7c771fa5ddbc25d8dcbd11f431c7"}, {"record": "wp-d-evidence/acceptance/A07-mismatch/RESULT.json", "sha256": "a40ed64880d59f25b041a8805e8846685615032b511f1fd5c0e0cb788e808e51"}, {"record": "wp-d-evidence/acceptance/A07-ready/RESULT.json", "sha256": "4be66a227c25c1d9c030925bb360dccfc6b77b90de624d09e4a01f2456d1d8a4"}, {"record": "wp-d-evidence/acceptance/A07-helper/RESULT.json", "sha256": "9acb620641f3416e91283a9aabc1e053875bda550e24242f516970431e354a13"}] |
| A08 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A08-partial/RESULT.json" |
| A09 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A09-controlled/RESULT.json" |
| A10 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A10-limit/RESULT.json" |
| A11 | PASS | reused accepted WP-B/C | "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json" |
| A12 | PASS | new component/runtime or current WP-D evidence reuse | ["wp-d-evidence/acceptance/A12-basic/RESULT.json", "wp-d-evidence/acceptance/A12-unicode/RESULT.json", "wp-d-evidence/acceptance/A12-ascii-dll/RESULT.json"] |
| A13 | PASS | new component/runtime or current WP-D evidence reuse | "wp-d-evidence/acceptance/A13/RESULT.json" |
| A14 | NOT_RUN | NOT_RUN | [] |
| A15 | NOT_RUN | NOT_RUN | [] |

## 5. A01 details

```json
{
  "record": "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json",
  "sha256": "8f3d9eb48269ddd19a9e70aa6882a7db63b515f302091c20db10483bdf560427",
  "sourceEvidence": [
    "wp-b-evidence/candidate1/formal-group-result.json",
    "wp-c-evidence/final-candidate/formal-group-result.json"
  ],
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "reused": true,
  "newRun": false,
  "actualCommand": "read-only verify two accepted five-session groups and final artifact equality",
  "identityEquality": "wp-d-evidence/FINAL_RELEASE_IDENTITY.json",
  "package": "NOT_RUN"
}
```

```json
{
  "result": "PASS",
  "source": [
    "wp-b-evidence/candidate1/formal-group-result.json",
    "wp-c-evidence/final-candidate/formal-group-result.json"
  ],
  "command": "read-only verify two accepted five-session groups and final artifact equality",
  "proof": "M1 original bytes/snapshots preserved; final Analyzer/DLL byte-identical to WP-C archived bytes"
}
```

```json
{
  "M1Candidate": "bc52e8009995b978e9600ca7be7ea9d6d654fe4f0209b0d115d8fb6c67c011bc",
  "finalCandidate": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "M1ReportHashes": [
    "5009e907b044b88e566548906a32a160cae967c3434ece8dbfe220ed93353412",
    "3eedd51a9818b86befa6253a100ccad4fa9916caf71473a32815679bf62da203",
    "0e670241c9d0d14c9102421b26f7920d225006b3188b2519f37d7fd40d249852",
    "ced4b4c64ea2e7415305bfcb8644aed031e31ead0129e11fb55a7c66a23280ba",
    "e4640a703915bfb5df82340c7d4664af3ffde3026ac5254678cd0c778f30e233"
  ],
  "fiveFinalProfileReportHashes": [
    "3cebe95ab59bfe0a01839d7fd1743c6381e99900e4ea3e7d5f5bd9d6d6c19733",
    "f987ff1e7cd93a172b0cddf33e91f8a3fd672949bb42976431a11068d1a7e262",
    "74fcd4946d158c8d5bd49eeb0d033011f7a2a573f7dcc904fb208644167d45e6",
    "27f1a5ccbd2649ef5d55250772cb324f8c3ca79b5682d2bb37de35767e6b9be0",
    "9c42f1c725cfae65b040e2b84286cd1bfadaa14a0df6efa1b2bfa103874e1c15"
  ],
  "sameReleaseBytes": true,
  "formalGroupsRerun": false
}
```

## 6. A02 details

```json
{
  "record": "wp-d-evidence/acceptance/A02/RESULT.json",
  "sha256": "dc037497961a3a2bc2e0b4b2ae7d9ad24ae78d5d92667aa6cd67c2ca7dde8345",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newComponent": true,
  "newRuntime": false,
  "actualCommand": "four recorded frozen validator invocations"
}
```

## 7. A03 details

```json
{
  "result": "BLOCKED",
  "A03InternalState": "BLOCKED_INPUT_PREPARATION",
  "formalMappingState": "NOT_RUN",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "positiveLinkage": "event/Evidence/process/session/backend/window/profile/DLL read-only checks completed",
  "negativeCases": [
    {
      "case": "duplicate-id",
      "result": "PASS expected rejection",
      "inputSha256": "847d7391ef64dc20028a360cf0a76c78834ad6a318db2602d9902997c61d7115",
      "stderrSha256": "86e570e024ba7baf4b78fe757002ad16484be18fbbdf3828e6ed44b94010325e",
      "diagnostic": {
        "reason": "Duplicate Evidence",
        "status": "FAIL"
      },
      "exit1Evidence": "executed loop reached third input preparation; FAIL branch would have broken and saved first-failure marker; validator source returns1 for this diagnostic",
      "reconstructedFromPreservedOutput": true,
      "rerun": false
    },
    {
      "case": "orphan-ref",
      "result": "PASS expected rejection",
      "inputSha256": "3184085094bb565af47c43d624cfe6cf22884ae4c8c50c21a9cbd5471ab37f7c",
      "stderrSha256": "c806b8fef55d0814c2aa14b7e98a01784b70bee13c63cd30c496d7cca6f0c0b2",
      "diagnostic": {
        "reason": "API Evidence reference",
        "status": "FAIL"
      },
      "exit1Evidence": "executed loop reached third input preparation; FAIL branch would have broken and saved first-failure marker; validator source returns1 for this diagnostic",
      "reconstructedFromPreservedOutput": true,
      "rerun": false
    },
    {
      "case": "hash-mismatch",
      "result": "NOT_RUN"
    }
  ],
  "failureRecord": "wp-d-evidence/A03_PREPACKAGE_BLOCKER.json",
  "packageLinkage": "NOT_RUN"
}
```

```json
{
  "WP-D": "BLOCKED",
  "stage": "A03 PRE-PACKAGE proof input preparation",
  "exactFailure": "KeyError: 'kind' in next(f for f in x['evidence'] if f['kind']=='api_entry_observed')",
  "attribution": "acceptance checker implementation defect; static Evidence legitimately lacks trace-only kind",
  "actualValidatorFailure": "NONE; both completed negative cases rejected as required",
  "hashMismatchValidatorInvoked": false,
  "correctedOrRetried": false,
  "thirdHarnessCorrection": "NOT_RUN / not authorized",
  "productionChanged": false,
  "packageCreated": false,
  "A15Executed": false,
  "M1FixBudget": "1/2 unchanged",
  "priorBlockerPreserved": true,
  "stop": "no further acceptance execution; supervisor decision required"
}
```

Package gate not reached. Formal mapping remains NOT_RUN per supervisor ordering; internal proof is BLOCKED. No hash-mismatch validator invocation/retry.

## 8. A04 details

```json
{
  "records": [
    "wp-d-evidence/acceptance/A04-zero/RESULT.json",
    "wp-d-evidence/acceptance/A04-early/RESULT.json"
  ],
  "reportHashes": [
    "a31fe5671f1892598f3a43d869f9cf8546dc8e6aa9fc3108b8aafd48275f4c96",
    "1d973cafb3c3cc34ddd8ae5e1c2f97a17eab2fef6de78ab5ef0ee5cff4ca7e3a"
  ],
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newRuntime": true,
  "zeroConclusion": "only not_observed_in_window; early incomplete remains unknown"
}
```

```json
{
  "name": "A04-zero",
  "mode": "zero",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 0,
  "oracleReturned": 0,
  "analyzerExit": 0,
  "session": "behavior:24a4a9f2fff1f3ace2da559e45d5f256",
  "pid": 16580,
  "creationTimeTicks": "134357939018579444",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": "2718876345832",
    "counterConsistency": true,
    "drain": "confirmed",
    "gate": "closed",
    "id": "behavior:24a4a9f2fff1f3ace2da559e45d5f256:window:1",
    "inflight": 0,
    "integrity": "complete",
    "openedQpc": "2718866428545",
    "quiescence": "confirmed",
    "ready": true
  },
  "eventCount": 0,
  "eventSequences": [],
  "loss": {
    "consumed": 0,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 0,
    "queueLoss": 0,
    "retained": 0
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357939018579444",
    "exitCode": 0,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 16580,
    "terminationRequested": false
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "a31fe5671f1892598f3a43d869f9cf8546dc8e6aa9fc3108b8aafd48275f4c96",
  "validator": "PASS",
  "behavioralAdditionsBytes": 2957,
  "terminalBytes": 1122,
  "terminalReserveRemaining": 15262,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
    "r:17ec5e6a95a89ec1144689174fadbc03fde4141c9139f84f32b2fca05dfe669f",
    "r:7e65fd778ddae4593342eec8a5000587b0e0f3500f2285bdd63b48ec3113a588",
    "r:46723cf22c71e0104061cdf4c90e36e2a92c76f8900057626efaa6d6c3fd9854",
    "r:88e98a1018ab18fa39a51e58e852ff0b9f4b55a9f8c2d2ce4c76fb60d385c8b5",
    "r:30b8cf86e558bb7e5f9daf7906d5de748098f08ebd0cf868f1e89da7fc353f63",
    "r:660281ccb971a7cb8d6aa284c2344b76a5367794b51b3b33da7790964cd4e46c",
    "r:d537fc2521ea9c4e40ea24653c7e4e0920120c30292310ca5d6a7066683e8b6f",
    "r:0be84457a4d118d65a7604d709352730e255180e5aca43c8d713f2e89a999c90",
    "r:08922661da45ecc5b631c5ed66a2937f77e5a79ed5c3f944ba20ebbae5a3678a"
  ],
  "phases": [
    "launch",
    "resumed",
    "ready",
    "open",
    "close",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {
    "goQpc": "2718866429272",
    "session": "behavior:24a4a9f2fff1f3ace2da559e45d5f256",
    "endQpc": "2718876346999"
  },
  "rootSignaledAtEnd": true
}
```

```json
{
  "name": "A04-early",
  "mode": "early",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 0,
  "oracleReturned": 0,
  "analyzerExit": 7,
  "session": "behavior:14fa01bf04925125fe1e5324cbf245fa",
  "pid": 98512,
  "creationTimeTicks": "134357939126778659",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": null,
    "counterConsistency": true,
    "drain": "unconfirmed",
    "gate": "not_opened",
    "id": "behavior:14fa01bf04925125fe1e5324cbf245fa:window:1",
    "inflight": 0,
    "integrity": "incomplete",
    "openedQpc": null,
    "quiescence": "unconfirmed",
    "ready": false
  },
  "eventCount": 0,
  "eventSequences": [],
  "loss": {
    "consumed": 0,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 0,
    "queueLoss": 0,
    "retained": 0
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357939126778659",
    "exitCode": 0,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 98512,
    "terminationRequested": false
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "1d973cafb3c3cc34ddd8ae5e1c2f97a17eab2fef6de78ab5ef0ee5cff4ca7e3a",
  "validator": "PASS",
  "behavioralAdditionsBytes": 3001,
  "terminalBytes": 1166,
  "terminalReserveRemaining": 15218,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e"
  ],
  "phases": [
    "launch",
    "resumed",
    "failure",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {},
  "rootSignaledAtEnd": true
}
```

## 9. A05 details

```json
{
  "record": "wp-d-evidence/acceptance/A05/RESULT.json",
  "sha256": "993f83e94bb9e6d3cb3fdde1b389e7420bd27e42ac1ee93931c6e44eb12a45c3",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "reusedComponent": true,
  "newComponent": true,
  "newRuntime": false,
  "eventLimitRuntimeCorroboration": "wp-d-evidence/acceptance/A08-partial/RESULT.json"
}
```

```json
{
  "item": "A05",
  "result": "PASS",
  "kind": "reused accepted exact algorithm components + new bad-sequence component",
  "queueFullContentionSource": "wp-c-evidence/affected-pod-component-01.xml",
  "queueFullContentionHash": "ea92dd6a783842568dcc574ad72c3b5534cf65d16acf8d974e61658cda8f6d46",
  "wireSourceHash": "0f5a821b11559ea92ac8a391511ba7bb64dd9e612b9dc87b219f39f246a83446",
  "productionNormalizerSourceHash": "32f80eaa750328f912b7719ab6a25bbecffcd764196f4a0be5f99d5c72d31b75",
  "sourceEquality": "WP-C candidate inputs byte-identical",
  "tryLock": "one attempt; no spin or consumer wait",
  "knownLoss": "queueLoss/contentionLoss/droppedKnown checked by accepted POD component",
  "badSequence": {
    "argv": [
      "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\trace_report_validate.exe",
      "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A05\\bad-sequence.json"
    ],
    "exit": 1,
    "diagnostic": "{\"reason\":\"Unexplained complete-window sequence gap\",\"status\":\"FAIL\"}\r\n",
    "inputHash": "0b1b2259050c048e94a5853c35308d3e6e929153e448859be6dfde3124f04f11"
  },
  "eventLimitSourceAudit": "actual frozen normalizer checks options.maxEvents then discarded++, accounting retained+discarded against consumed; partial source/count truth component accepted WP-C",
  "eventLimitRuntimeCorroboration": "reserved A08 case; not executed yet",
  "campaign": "NONE"
}
```

Event-limit source proof is now corroborated by actual A08 produced65/consumed65/retained64/discard1; no stress campaign.

## 10. A06 details

```json
{
  "record": "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json",
  "sha256": "8f3d9eb48269ddd19a9e70aa6882a7db63b515f302091c20db10483bdf560427",
  "sourceEvidence": [
    "wp-c-evidence/final-candidate/formal-group-result.json",
    "wp-c-evidence/directed-tests.json",
    "wp-c-evidence/POINTER_AND_BOUNDARY_AUDIT.json"
  ],
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "reused": true,
  "newRun": false,
  "actualCommand": "read-only inspect accepted oracleFacts/LastError/components and identical source/binaries",
  "identityEquality": "wp-d-evidence/FINAL_RELEASE_IDENTITY.json",
  "package": "NOT_RUN"
}
```

```json
{
  "result": "PASS",
  "source": [
    "wp-c-evidence/final-candidate/formal-group-result.json",
    "wp-c-evidence/directed-tests.json",
    "wp-c-evidence/POINTER_AND_BOUNDARY_AUDIT.json"
  ],
  "command": "read-only inspect accepted oracleFacts/LastError/components and identical source/binaries",
  "proof": "all five session calls/returns/entries separate; LastError flag true; accepted source wrapper return audit and components; no production return field"
}
```

## 11. A07 details

```json
{
  "records": [
    {
      "record": "wp-d-evidence/acceptance/A07-missing/RESULT.json",
      "sha256": "c986132ddd7a7610b73330e058cef199365f7c771fa5ddbc25d8dcbd11f431c7"
    },
    {
      "record": "wp-d-evidence/acceptance/A07-mismatch/RESULT.json",
      "sha256": "a40ed64880d59f25b041a8805e8846685615032b511f1fd5c0e0cb788e808e51"
    },
    {
      "record": "wp-d-evidence/acceptance/A07-ready/RESULT.json",
      "sha256": "4be66a227c25c1d9c030925bb360dccfc6b77b90de624d09e4a01f2456d1d8a4"
    },
    {
      "record": "wp-d-evidence/acceptance/A07-helper/RESULT.json",
      "sha256": "9acb620641f3416e91283a9aabc1e053875bda550e24242f516970431e354a13"
    }
  ],
  "productionCandidate": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "READYProof": "source-identical test-only actual wait path, no JSON fabrication",
  "noProductionSeam": true,
  "oldBlocker": "preserved WP_D_FINAL_REPORT.md; not rewritten",
  "newRuntime": true,
  "newComponent": true
}
```

```json
{
  "result": "PASS",
  "case": "A07-missing",
  "exit": 5,
  "failure": null,
  "noLaunch": true,
  "noFallback": true,
  "reportSha256": "6e53c91cfc8aa8154743620a535eddfdd4d694e9c2d681ee5a9e51fe4084daca",
  "validator": "PASS",
  "copiedAnalyzerHash": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058",
  "originalDllHash": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5"
}
```

```json
{
  "result": "PASS",
  "case": "A07-mismatch",
  "exit": 5,
  "failure": null,
  "noLaunch": true,
  "noFallback": true,
  "reportSha256": "3e861a9760d3aa4e9223c790f2f20d718be4ce60eb09c59c98ed56d881aa615d",
  "validator": "PASS",
  "copiedAnalyzerHash": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058",
  "originalDllHash": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5"
}
```

```json
{
  "name": "A07-ready",
  "mode": "ready",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "analyzerExit": 0,
  "session": "behavior:482763dc2ef9bab689049f516394f34f",
  "pid": 181244,
  "creationTimeTicks": "134357940353261475",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": null,
    "counterConsistency": true,
    "drain": "unconfirmed",
    "gate": "not_opened",
    "id": "behavior:482763dc2ef9bab689049f516394f34f:window:1",
    "inflight": 0,
    "integrity": "incomplete",
    "openedQpc": null,
    "quiescence": "unconfirmed",
    "ready": false
  },
  "eventCount": 0,
  "eventSequences": [],
  "loss": {
    "consumed": 0,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 0,
    "queueLoss": 0,
    "retained": 0
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357940353261475",
    "exitCode": 1073741825,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 181244,
    "terminationRequested": true
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "66050d6a3c132fda0a6d198063cbed69c2f9d56358a1823fdac02d31685800c0",
  "validator": "PASS",
  "behavioralAdditionsBytes": 3005,
  "terminalBytes": 1166,
  "terminalReserveRemaining": 15218,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e"
  ],
  "phases": [
    "launch",
    "resumed",
    "failure",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {},
  "rootSignaledAtEnd": true
}
```

```json
{
  "result": "PASS",
  "exit": 0,
  "proof": {
    "CreateProcessCalls": 0,
    "assertions": 12,
    "helperError": 5,
    "helperRejected": 1,
    "mappingBytes": 65536,
    "queueSlots": 256,
    "result": "PASS",
    "slotBytes": 96,
    "terminalReserve": 16384
  },
  "failure": null,
  "helperRootCreated": false
}
```

## 12. A08 details

```json
{
  "record": "wp-d-evidence/acceptance/A08-partial/RESULT.json",
  "sha256": "d45ee49971e43eadef76453f17260194764cb429c9f98faa62a3cdf37215ccd1",
  "reportSha256": "c935850698cb061bf6b7f8c75dbff2919ced70dd523610a1551d41528aee1f80",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newRuntime": true,
  "validator": "PASS",
  "resourceProof": null
}
```

```json
{
  "name": "A08-partial",
  "mode": "partial",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 65,
  "oracleReturned": 65,
  "analyzerExit": 8,
  "session": "behavior:71ba1b9d1d67c5815def2f3c3d6aaece",
  "pid": 78932,
  "creationTimeTicks": "134357940872170375",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": "2720729788127",
    "counterConsistency": true,
    "drain": "confirmed",
    "gate": "closed",
    "id": "behavior:71ba1b9d1d67c5815def2f3c3d6aaece:window:1",
    "inflight": 0,
    "integrity": "incomplete",
    "openedQpc": "2720719874591",
    "quiescence": "confirmed",
    "ready": true
  },
  "eventCount": 64,
  "eventSequences": [
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
    33,
    34,
    35,
    36,
    37,
    38,
    39,
    40,
    41,
    42,
    43,
    44,
    45,
    46,
    47,
    48,
    49,
    50,
    51,
    52,
    53,
    54,
    55,
    56,
    57,
    58,
    59,
    60,
    61,
    62,
    63,
    64
  ],
  "loss": {
    "consumed": 65,
    "contentionLoss": 0,
    "discardedKnown": 1,
    "droppedKnown": 1,
    "lossUnknown": false,
    "produced": 65,
    "queueLoss": 0,
    "retained": 64
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357940872170375",
    "exitCode": 0,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 78932,
    "terminationRequested": false
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "c935850698cb061bf6b7f8c75dbff2919ced70dd523610a1551d41528aee1f80",
  "validator": "PASS",
  "behavioralAdditionsBytes": 112500,
  "terminalBytes": 1190,
  "terminalReserveRemaining": 15194,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
    "r:9d861c590b00ca70411981c4b06a9f848b5a6af7b2d3b61d015b08cbbfdb56eb",
    "r:2f788c817be027e1efa5f3c4e01101419f016a9212530311fee2e7c746403499",
    "r:1df6c246cbda2e8ec60c55a93d43ad185a2a236ff1daa45594d6a576d32db8ff",
    "r:31d9136e3703ed2b4f911c494dc44b957547454dba29b4e6e72d6d40005ca46f",
    "r:32864da0505a38b7eae0f798dcc0f2b5106f805e17e633d43fd5d93330a44892",
    "r:ca44030be34321fdd8b8e044ec4b014238bbbcbb1c10a986ceccef501a321990",
    "r:68f1f83615397e54210cd3d9a457943da07bfb009611fbb86c0b7faa1ed01a6d",
    "r:75c329105485f930a726fd78499fe62ed29374dd6a3012d8ce03d533208ac9a8"
  ],
  "phases": [
    "launch",
    "resumed",
    "ready",
    "open",
    "close",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {
    "goQpc": "2720719875403",
    "session": "behavior:71ba1b9d1d67c5815def2f3c3d6aaece",
    "endQpc": "2720729789921"
  },
  "rootSignaledAtEnd": true
}
```

## 13. A09 details

```json
{
  "record": "wp-d-evidence/acceptance/A09-controlled/RESULT.json",
  "sha256": "ecd8fb16fa712cfc37034ba596ec600fe5040accf85681c69e2ccccd6525bbf2",
  "reportSha256": "6d0329178fa5036d389ae5d1001b457745900cec9b2c1ac914d86ea95d4715f7",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newRuntime": true,
  "validator": "PASS",
  "resourceProof": null
}
```

```json
{
  "name": "A09-controlled",
  "mode": "controlled",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 1,
  "oracleReturned": 1,
  "analyzerExit": 0,
  "session": "behavior:cda1170e3582279065b46db0cc74cd9b",
  "pid": 26264,
  "creationTimeTicks": "134357940974245069",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": "2720832058975",
    "counterConsistency": true,
    "drain": "confirmed",
    "gate": "closed",
    "id": "behavior:cda1170e3582279065b46db0cc74cd9b:window:1",
    "inflight": 0,
    "integrity": "complete",
    "openedQpc": "2720821960801",
    "quiescence": "confirmed",
    "ready": true
  },
  "eventCount": 1,
  "eventSequences": [
    1
  ],
  "loss": {
    "consumed": 1,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 1,
    "queueLoss": 0,
    "retained": 1
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357940974245069",
    "exitCode": 1073741825,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 26264,
    "terminationRequested": true
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "6d0329178fa5036d389ae5d1001b457745900cec9b2c1ac914d86ea95d4715f7",
  "validator": "PASS",
  "behavioralAdditionsBytes": 4649,
  "terminalBytes": 1108,
  "terminalReserveRemaining": 15276,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
    "r:18b72718aefd6933f3f29496e7adfaee4f82e5ff95b934deac6340c6c1be7d65",
    "r:25a4a4ad61913705310021b1d3df28d588db997a17c6adac875d83a6bec62439",
    "r:afb926a1edc04f5ad991b60796920b574ff4152f62d9cedee6e074930ae4d8c8",
    "r:128ec1352162ebf93d0d923c911362a058177c5b3f13f2015fb31190bc070d5f",
    "r:9893a122d1c9e154157e12d82a640f823a8ef6b821b47aac67912fa57abb223e",
    "r:748dcc7232fe451c76974f14a2cbe9cf6d81222dd78b20bf7f3ab3831fec1e8f",
    "r:9deabfda5ad8f38fc0a8fde7841f2288cde3f97c700064ff9b09433fcd51f211",
    "r:548bf99a8dec110c0f8f8dd943be7f65970e77a1849192e7408da40ca1a40358"
  ],
  "phases": [
    "launch",
    "resumed",
    "ready",
    "open",
    "close",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {
    "goQpc": "2720821961359",
    "session": "behavior:cda1170e3582279065b46db0cc74cd9b"
  },
  "rootSignaledAtEnd": true
}
```

## 14. A10 details

```json
{
  "record": "wp-d-evidence/acceptance/A10-limit/RESULT.json",
  "sha256": "fb401ede32b8063d840cf0e1530797e488cccb763fc5be307068da4def1db8b5",
  "reportSha256": "c323d54396a0f7666b15ce8758f5fcc11b6730641319b7ddf537bbb6b8d59614",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newRuntime": true,
  "validator": "PASS",
  "resourceProof": {
    "kind": "new local component measurement + fixed source/compiled constant + actual production boundary",
    "mappingApi": "anonymous page-file-backed CreateFileMappingW 65536 / MapViewOfFile 65536",
    "measuredComponentRegionBytes": 65536,
    "VirtualQueryBytes": 48,
    "productionMappingSource": "unchanged m1_run.cpp calls actual same allocation/view with mappingBytes=65536; activated by boundary real session",
    "productionMapSizeDirectlyReadFromTarget": false,
    "queueAndSlotCompiledProof": "A07-helper RESULT mappingBytes65536/queueSlots256/slotBytes96; actual queue used by 1024-event session",
    "runtimeBoundary": "wp-d-evidence/acceptance/A10-limit/RESULT.json",
    "reportChargeAndReserve": "computed from actual serialized report using frozen rev6 algorithm; validator PASS"
  }
}
```

```json
{
  "name": "A10-limit",
  "mode": "limit",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 1024,
  "oracleReturned": 1024,
  "analyzerExit": 0,
  "session": "behavior:a7ae8da578c1181b047d432426b21480",
  "pid": 26064,
  "creationTimeTicks": "134357941087380307",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": "2721035061276",
    "counterConsistency": true,
    "drain": "confirmed",
    "gate": "closed",
    "id": "behavior:a7ae8da578c1181b047d432426b21480:window:1",
    "inflight": 0,
    "integrity": "complete",
    "openedQpc": "2720935060415",
    "quiescence": "confirmed",
    "ready": true
  },
  "eventCount": 1024,
  "eventSequences": [
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    28,
    29,
    30,
    31,
    32,
    33,
    34,
    35,
    36,
    37,
    38,
    39,
    40,
    41,
    42,
    43,
    44,
    45,
    46,
    47,
    48,
    49,
    50,
    51,
    52,
    53,
    54,
    55,
    56,
    57,
    58,
    59,
    60,
    61,
    62,
    63,
    64,
    65,
    66,
    67,
    68,
    69,
    70,
    71,
    72,
    73,
    74,
    75,
    76,
    77,
    78,
    79,
    80,
    81,
    82,
    83,
    84,
    85,
    86,
    87,
    88,
    89,
    90,
    91,
    92,
    93,
    94,
    95,
    96,
    97,
    98,
    99,
    100,
    101,
    102,
    103,
    104,
    105,
    106,
    107,
    108,
    109,
    110,
    111,
    112,
    113,
    114,
    115,
    116,
    117,
    118,
    119,
    120,
    121,
    122,
    123,
    124,
    125,
    126,
    127,
    128,
    129,
    130,
    131,
    132,
    133,
    134,
    135,
    136,
    137,
    138,
    139,
    140,
    141,
    142,
    143,
    144,
    145,
    146,
    147,
    148,
    149,
    150,
    151,
    152,
    153,
    154,
    155,
    156,
    157,
    158,
    159,
    160,
    161,
    162,
    163,
    164,
    165,
    166,
    167,
    168,
    169,
    170,
    171,
    172,
    173,
    174,
    175,
    176,
    177,
    178,
    179,
    180,
    181,
    182,
    183,
    184,
    185,
    186,
    187,
    188,
    189,
    190,
    191,
    192,
    193,
    194,
    195,
    196,
    197,
    198,
    199,
    200,
    201,
    202,
    203,
    204,
    205,
    206,
    207,
    208,
    209,
    210,
    211,
    212,
    213,
    214,
    215,
    216,
    217,
    218,
    219,
    220,
    221,
    222,
    223,
    224,
    225,
    226,
    227,
    228,
    229,
    230,
    231,
    232,
    233,
    234,
    235,
    236,
    237,
    238,
    239,
    240,
    241,
    242,
    243,
    244,
    245,
    246,
    247,
    248,
    249,
    250,
    251,
    252,
    253,
    254,
    255,
    256,
    257,
    258,
    259,
    260,
    261,
    262,
    263,
    264,
    265,
    266,
    267,
    268,
    269,
    270,
    271,
    272,
    273,
    274,
    275,
    276,
    277,
    278,
    279,
    280,
    281,
    282,
    283,
    284,
    285,
    286,
    287,
    288,
    289,
    290,
    291,
    292,
    293,
    294,
    295,
    296,
    297,
    298,
    299,
    300,
    301,
    302,
    303,
    304,
    305,
    306,
    307,
    308,
    309,
    310,
    311,
    312,
    313,
    314,
    315,
    316,
    317,
    318,
    319,
    320,
    321,
    322,
    323,
    324,
    325,
    326,
    327,
    328,
    329,
    330,
    331,
    332,
    333,
    334,
    335,
    336,
    337,
    338,
    339,
    340,
    341,
    342,
    343,
    344,
    345,
    346,
    347,
    348,
    349,
    350,
    351,
    352,
    353,
    354,
    355,
    356,
    357,
    358,
    359,
    360,
    361,
    362,
    363,
    364,
    365,
    366,
    367,
    368,
    369,
    370,
    371,
    372,
    373,
    374,
    375,
    376,
    377,
    378,
    379,
    380,
    381,
    382,
    383,
    384,
    385,
    386,
    387,
    388,
    389,
    390,
    391,
    392,
    393,
    394,
    395,
    396,
    397,
    398,
    399,
    400,
    401,
    402,
    403,
    404,
    405,
    406,
    407,
    408,
    409,
    410,
    411,
    412,
    413,
    414,
    415,
    416,
    417,
    418,
    419,
    420,
    421,
    422,
    423,
    424,
    425,
    426,
    427,
    428,
    429,
    430,
    431,
    432,
    433,
    434,
    435,
    436,
    437,
    438,
    439,
    440,
    441,
    442,
    443,
    444,
    445,
    446,
    447,
    448,
    449,
    450,
    451,
    452,
    453,
    454,
    455,
    456,
    457,
    458,
    459,
    460,
    461,
    462,
    463,
    464,
    465,
    466,
    467,
    468,
    469,
    470,
    471,
    472,
    473,
    474,
    475,
    476,
    477,
    478,
    479,
    480,
    481,
    482,
    483,
    484,
    485,
    486,
    487,
    488,
    489,
    490,
    491,
    492,
    493,
    494,
    495,
    496,
    497,
    498,
    499,
    500,
    501,
    502,
    503,
    504,
    505,
    506,
    507,
    508,
    509,
    510,
    511,
    512,
    513,
    514,
    515,
    516,
    517,
    518,
    519,
    520,
    521,
    522,
    523,
    524,
    525,
    526,
    527,
    528,
    529,
    530,
    531,
    532,
    533,
    534,
    535,
    536,
    537,
    538,
    539,
    540,
    541,
    542,
    543,
    544,
    545,
    546,
    547,
    548,
    549,
    550,
    551,
    552,
    553,
    554,
    555,
    556,
    557,
    558,
    559,
    560,
    561,
    562,
    563,
    564,
    565,
    566,
    567,
    568,
    569,
    570,
    571,
    572,
    573,
    574,
    575,
    576,
    577,
    578,
    579,
    580,
    581,
    582,
    583,
    584,
    585,
    586,
    587,
    588,
    589,
    590,
    591,
    592,
    593,
    594,
    595,
    596,
    597,
    598,
    599,
    600,
    601,
    602,
    603,
    604,
    605,
    606,
    607,
    608,
    609,
    610,
    611,
    612,
    613,
    614,
    615,
    616,
    617,
    618,
    619,
    620,
    621,
    622,
    623,
    624,
    625,
    626,
    627,
    628,
    629,
    630,
    631,
    632,
    633,
    634,
    635,
    636,
    637,
    638,
    639,
    640,
    641,
    642,
    643,
    644,
    645,
    646,
    647,
    648,
    649,
    650,
    651,
    652,
    653,
    654,
    655,
    656,
    657,
    658,
    659,
    660,
    661,
    662,
    663,
    664,
    665,
    666,
    667,
    668,
    669,
    670,
    671,
    672,
    673,
    674,
    675,
    676,
    677,
    678,
    679,
    680,
    681,
    682,
    683,
    684,
    685,
    686,
    687,
    688,
    689,
    690,
    691,
    692,
    693,
    694,
    695,
    696,
    697,
    698,
    699,
    700,
    701,
    702,
    703,
    704,
    705,
    706,
    707,
    708,
    709,
    710,
    711,
    712,
    713,
    714,
    715,
    716,
    717,
    718,
    719,
    720,
    721,
    722,
    723,
    724,
    725,
    726,
    727,
    728,
    729,
    730,
    731,
    732,
    733,
    734,
    735,
    736,
    737,
    738,
    739,
    740,
    741,
    742,
    743,
    744,
    745,
    746,
    747,
    748,
    749,
    750,
    751,
    752,
    753,
    754,
    755,
    756,
    757,
    758,
    759,
    760,
    761,
    762,
    763,
    764,
    765,
    766,
    767,
    768,
    769,
    770,
    771,
    772,
    773,
    774,
    775,
    776,
    777,
    778,
    779,
    780,
    781,
    782,
    783,
    784,
    785,
    786,
    787,
    788,
    789,
    790,
    791,
    792,
    793,
    794,
    795,
    796,
    797,
    798,
    799,
    800,
    801,
    802,
    803,
    804,
    805,
    806,
    807,
    808,
    809,
    810,
    811,
    812,
    813,
    814,
    815,
    816,
    817,
    818,
    819,
    820,
    821,
    822,
    823,
    824,
    825,
    826,
    827,
    828,
    829,
    830,
    831,
    832,
    833,
    834,
    835,
    836,
    837,
    838,
    839,
    840,
    841,
    842,
    843,
    844,
    845,
    846,
    847,
    848,
    849,
    850,
    851,
    852,
    853,
    854,
    855,
    856,
    857,
    858,
    859,
    860,
    861,
    862,
    863,
    864,
    865,
    866,
    867,
    868,
    869,
    870,
    871,
    872,
    873,
    874,
    875,
    876,
    877,
    878,
    879,
    880,
    881,
    882,
    883,
    884,
    885,
    886,
    887,
    888,
    889,
    890,
    891,
    892,
    893,
    894,
    895,
    896,
    897,
    898,
    899,
    900,
    901,
    902,
    903,
    904,
    905,
    906,
    907,
    908,
    909,
    910,
    911,
    912,
    913,
    914,
    915,
    916,
    917,
    918,
    919,
    920,
    921,
    922,
    923,
    924,
    925,
    926,
    927,
    928,
    929,
    930,
    931,
    932,
    933,
    934,
    935,
    936,
    937,
    938,
    939,
    940,
    941,
    942,
    943,
    944,
    945,
    946,
    947,
    948,
    949,
    950,
    951,
    952,
    953,
    954,
    955,
    956,
    957,
    958,
    959,
    960,
    961,
    962,
    963,
    964,
    965,
    966,
    967,
    968,
    969,
    970,
    971,
    972,
    973,
    974,
    975,
    976,
    977,
    978,
    979,
    980,
    981,
    982,
    983,
    984,
    985,
    986,
    987,
    988,
    989,
    990,
    991,
    992,
    993,
    994,
    995,
    996,
    997,
    998,
    999,
    1000,
    1001,
    1002,
    1003,
    1004,
    1005,
    1006,
    1007,
    1008,
    1009,
    1010,
    1011,
    1012,
    1013,
    1014,
    1015,
    1016,
    1017,
    1018,
    1019,
    1020,
    1021,
    1022,
    1023,
    1024
  ],
  "loss": {
    "consumed": 1024,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 1024,
    "queueLoss": 0,
    "retained": 1024
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357941087380307",
    "exitCode": 0,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 26064,
    "terminationRequested": false
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "c323d54396a0f7666b15ce8758f5fcc11b6730641319b7ddf537bbb6b8d59614",
  "validator": "PASS",
  "behavioralAdditionsBytes": 1755792,
  "terminalBytes": 1120,
  "terminalReserveRemaining": 15264,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
    "r:fd5485fe27fea563bef025d0d0697ab9dec88d2d90c7fa07bc233b1ab13cf849",
    "r:3b405a1180e34a6c72289017954df0842bf7066631c05525340083883135539d",
    "r:d6fae8fda65a844654b698dd1a09707ba43ef38d90e7e7e1bf40b8b29d64f6a2",
    "r:0c622c62a64291c6c34085717cf37e0e0770c436cb60ad5235ed24f7d27a6275",
    "r:bfe6710e632bbbf1f869abe37d3945eb030aeb9dbb7d5c304941c144613d2548",
    "r:95f3ba8a2d002f9d01fbc92189a388c79dd00913597f92ee6e1a71d17a30e6b9",
    "r:a73b5a93258fe58b6dc0cda6dbe1ec7b4b691aacfa3f342f9834f8d2852b6f30",
    "r:a1003cfad5369e40b15094bc9c08a66e0b7544b813aacbe1a8b169c0527c659a"
  ],
  "phases": [
    "launch",
    "resumed",
    "ready",
    "open",
    "close",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {
    "goQpc": "2720935061059",
    "session": "behavior:a7ae8da578c1181b047d432426b21480",
    "endQpc": "2721035069410"
  },
  "rootSignaledAtEnd": true
}
```

## 15. A11 details

```json
{
  "record": "wp-d-evidence/REUSED_ACCEPTANCE_PROOF.json",
  "sha256": "8f3d9eb48269ddd19a9e70aa6882a7db63b515f302091c20db10483bdf560427",
  "sourceEvidence": [
    "wp-c-evidence/final-candidate/formal-group-result.json",
    "wp-c-evidence/POINTER_AND_BOUNDARY_AUDIT.json",
    "wp-c-evidence/directed-tests.json"
  ],
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "reused": true,
  "newRun": false,
  "actualCommand": "read-only inspect accepted four-API five-session group and identical DLL/source",
  "identityEquality": "wp-d-evidence/FINAL_RELEASE_IDENTITY.json",
  "package": "NOT_RUN"
}
```

```json
{
  "result": "PASS",
  "source": [
    "wp-c-evidence/final-candidate/formal-group-result.json",
    "wp-c-evidence/POINTER_AND_BOUNDARY_AUDIT.json",
    "wp-c-evidence/directed-tests.json"
  ],
  "command": "read-only inspect accepted four-API five-session group and identical DLL/source",
  "proof": "IDs0-3, both ID3 nullness classes and privacy proof remain identical"
}
```

## 16. A12 details

```json
{
  "records": [
    "wp-d-evidence/acceptance/A12-basic/RESULT.json",
    "wp-d-evidence/acceptance/A12-unicode/RESULT.json",
    "wp-d-evidence/acceptance/A12-ascii-dll/RESULT.json"
  ],
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newRuntime": true,
  "newComponent": true,
  "productionParameterOrOutputSemanticsChanged": false
}
```

```json
{
  "item": "A12 basic",
  "result": "PASS",
  "cases": [
    {
      "case": "mandatory-end",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json"
      ]
    },
    {
      "case": "relative-exe",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "relative.exe",
        "--json",
        "--end-target"
      ]
    },
    {
      "case": "duration-low",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json",
        "--end-target",
        "--duration-ms",
        "99"
      ]
    },
    {
      "case": "duration-high",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json",
        "--end-target",
        "--duration-ms",
        "10001"
      ]
    },
    {
      "case": "events-low",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json",
        "--end-target",
        "--max-events",
        "0"
      ]
    },
    {
      "case": "events-high",
      "result": "PASS",
      "exit": 2,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "run",
        "--exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json",
        "--end-target",
        "--max-events",
        "1025"
      ]
    },
    {
      "case": "static-baseline-source",
      "result": "PASS",
      "exit": 0,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "analyze",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json"
      ]
    },
    {
      "case": "revision2-accepted-not-running",
      "result": "PASS",
      "exit": 7,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "observe",
        "--baseline",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A12-basic\\revision2-baseline.json",
        "--json"
      ]
    },
    {
      "case": "baseline-reject-5",
      "result": "PASS",
      "exit": 3,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "observe",
        "--baseline",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A12-basic\\rejected-baseline-5.json",
        "--json"
      ]
    },
    {
      "case": "baseline-reject-6",
      "result": "PASS",
      "exit": 3,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "observe",
        "--baseline",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A12-basic\\rejected-baseline-6.json",
        "--json"
      ]
    },
    {
      "case": "unknown-revision",
      "result": "PASS",
      "exit": 1,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\trace_report_validate.exe",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A12-basic\\unknown-revision.json"
      ]
    },
    {
      "case": "output-no-overwrite",
      "result": "PASS",
      "exit": 6,
      "argv": [
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\final-release\\analyzer.exe",
        "analyze",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\harness-bin\\wp_d_fixture.exe",
        "--json",
        "--output",
        "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\wp-d-evidence\\acceptance\\A12-basic\\existing-output.json"
      ]
    }
  ],
  "baselineModel": "new test-only revision2 static model from actual production static result; never runtime evidence",
  "remaining": [
    "Unicode target",
    "ASCII instrumentation path",
    "stdio runtime isolation"
  ]
}
```

```json
{
  "name": "A12-unicode",
  "mode": "unicode",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "result": "PASS",
  "oracleCalled": 1,
  "oracleReturned": 1,
  "analyzerExit": 0,
  "session": "behavior:22b9f752350c65e7a97787da1634f9f9",
  "pid": 176080,
  "creationTimeTicks": "134357944760648541",
  "profile": {
    "apis": [
      "GetLocalTime",
      "GetTimeZoneInformation",
      "GetDynamicTimeZoneInformation",
      "SystemTimeToTzSpecificLocalTime"
    ],
    "id": "v04-win32-tz-1"
  },
  "backend": {
    "architecture": "x64",
    "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "dllSha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
    "id": "detours:97082e286dc4b1f6e6b7c93a7c5136dc8bac251a8b0cf635995d4c18f2fa71e4",
    "provider": "detours",
    "version": "4.0.1"
  },
  "window": {
    "closedQpc": "2724618351490",
    "counterConsistency": true,
    "drain": "confirmed",
    "gate": "closed",
    "id": "behavior:22b9f752350c65e7a97787da1634f9f9:window:1",
    "inflight": 0,
    "integrity": "complete",
    "openedQpc": "2724608464695",
    "quiescence": "confirmed",
    "ready": true
  },
  "eventCount": 1,
  "eventSequences": [
    1
  ],
  "loss": {
    "consumed": 1,
    "contentionLoss": 0,
    "discardedKnown": 0,
    "droppedKnown": 0,
    "lossUnknown": false,
    "produced": 1,
    "queueLoss": 0,
    "retained": 1
  },
  "cleanup": {
    "resourcesReleased": true,
    "status": "confirmed",
    "targetExited": true
  },
  "rootExit": {
    "creationTimeTicks": "134357944760648541",
    "exitCode": 0,
    "handleSignaled": true,
    "phase": "root_exit",
    "pid": 176080,
    "terminationRequested": false
  },
  "retainedRootHandleSignaled": true,
  "rootResidue": 0,
  "reportSha256": "a99fa995fda668c1cc711aab8a2f9a648da0de46481f7a92e967636cbfeef559",
  "validator": "PASS",
  "behavioralAdditionsBytes": 4691,
  "terminalBytes": 1108,
  "terminalReserveRemaining": 15276,
  "staticRuntimeEvidenceIds": [
    "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
    "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
    "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
    "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
    "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
    "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
    "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
    "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
    "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
    "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
    "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
    "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
    "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
    "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
    "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
    "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
    "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
    "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
    "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
    "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
    "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
    "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
    "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
    "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
    "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
    "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
    "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
    "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
    "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
    "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
    "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
    "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
    "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
    "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
    "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
    "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
    "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
    "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
    "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
    "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
    "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
    "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
    "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
    "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
    "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
    "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2",
    "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
    "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
    "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
    "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
    "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
    "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
    "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
    "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
    "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
    "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
    "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
    "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
    "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
    "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
    "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
    "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
    "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
    "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
    "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
    "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
    "r:a6f606bb9ede0c2f383a3279196a028e1de3e649ec34c76e28ef8a9e0dd26e78",
    "r:b6113f7b644df245854b87950bc58c2c152440e1968c4950c73e3178d4cd5ec8",
    "r:5cefbacc8713fcdcbb597dbebd5ec45b9d945314fc8f4db7b5dd180cb90f1384",
    "r:6e69f8250b26dda3e395e5a4af97a7aaf482ac73677988138b64c51650b5f459",
    "r:92332cd4e1f1c114ab794fd7cb156b90fbb4d4f0ad6cada22baa6d077de129b2",
    "r:257641c157fb37b77aefa4467fffb72180b36ab6e4503ad0515fa36384acdb97",
    "r:87c240925106e614b6fce5235fcdd9c1855e456b37f45079d6452e6e3b46ceb2",
    "r:42873f977d5796a080de3b42513835a7d00a649dd38b4f18ef740b48dbd6a5a0",
    "r:434c33735a8359302f6db81aaeb918e23eb4101e1f41ecec5bd0c4e48c4e4fbc"
  ],
  "phases": [
    "launch",
    "resumed",
    "ready",
    "open",
    "close",
    "window_frozen",
    "root_exit",
    "cleanup"
  ],
  "readerErrors": [],
  "handshake": {
    "goQpc": "2724608465264",
    "session": "behavior:22b9f752350c65e7a97787da1634f9f9",
    "endQpc": "2724618352862"
  },
  "rootSignaledAtEnd": true
}
```

```json
{
  "result": "PASS",
  "exit": 3,
  "failure": null,
  "noLaunch": true,
  "noFallback": true,
  "reportSha256": "00f9d5b2bc2b6a0fe67021a34bcbfe6417788270e883e399ce105e022b117a98"
}
```

## 17. A13 details

```json
{
  "record": "wp-d-evidence/acceptance/A13/RESULT.json",
  "sha256": "62a2dfd1fbfcea4578ce47e4054ea16ca334630c949833804f962eae66a73bff",
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "newComponent": true,
  "runtimeEvidenceReusedFromCurrentWPD": true
}
```

```json
{
  "item": "A13",
  "result": "PASS",
  "productionIdentity": "same accepted WP-C Analyzer/DLL",
  "isolation": {
    "ANALYZER_TESTING": false,
    "fixtureNamePathRecognition": false,
    "fixtureSpecificCode": false,
    "productionHandshakeEntry": false,
    "arbitraryAPIList": false,
    "FridaFallback": false
  },
  "flags": [
    {
      "project": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/analyzer_core.vcxproj",
      "sha256": "28aa595f6c87fbec7a370559bf93d4fccf8fcc15a536e7bb98510f8d39e3235e",
      "ANALYZER_TESTING": false
    },
    {
      "project": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/analyzer_m1_run.vcxproj",
      "sha256": "c8134ae02ae72b57ab4d87ae58159d42fc10e01e9d564fa6d9856e8eb314c330",
      "ANALYZER_TESTING": false
    },
    {
      "project": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/analyzer_m1_instrumentation.vcxproj",
      "sha256": "80ee35bc3e3ee306013547866f66564beb3aff3ad822545e348662388c9aae40",
      "ANALYZER_TESTING": false
    },
    {
      "project": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/analyzer.vcxproj",
      "sha256": "3b62866959cf229185e774f33152f1e8ae0eda7417202a0a982d4fdacee12fbc",
      "ANALYZER_TESTING": false
    }
  ],
  "productionSources": [
    {
      "path": "src/main.cpp",
      "sha256": "b64e5c20fce1b519e8584ebf2395da19278213a9ce16bb4a2851c1167c0104c0"
    },
    {
      "path": "src/m1_run.cpp",
      "sha256": "32f80eaa750328f912b7719ab6a25bbecffcd764196f4a0be5f99d5c72d31b75"
    },
    {
      "path": "src/m1_run_cli.cpp",
      "sha256": "b45d26d09a76a7fe1110ecde36c09b1ef95858f1e206314dbf5bbf2bab414f76"
    },
    {
      "path": "src/m1_instrumentation.cpp",
      "sha256": "f83eb8a5969485bc1421334d58a413036328047ac289607bfd50ba77bcd6052e"
    },
    {
      "path": "src/m1_wire.h",
      "sha256": "0f5a821b11559ea92ac8a391511ba7bb64dd9e612b9dc87b219f39f246a83446"
    },
    {
      "path": "src/m1_api_hooks.h",
      "sha256": "054c96decdca56fbb57fc76124db7a16a58191899489946471869aa3c78fbd14"
    }
  ],
  "regression": {
    "staticCLI": "A12-basic/static-baseline-source",
    "runtime": "A08-partial",
    "eightCapabilities": [
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 0,
        "id": "static.file_identity",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/application/path",
          "/application/sha256",
          "/application/identityStatus"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "static",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 66,
        "id": "static.pe_imports",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/staticAnalysis/pe",
          "/staticAnalysis/imports/normal"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "static",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 0,
        "id": "static.version_metadata",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/application/fileVersion",
          "/application/productName",
          "/application/companyName",
          "/application/metadataLanguage",
          "/application/metadataProvenance"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "static",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 0,
        "id": "static.companion_metadata",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/staticAnalysis/directory"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "static",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 0,
        "id": "derived.timezone_hints",
        "limitations": [],
        "origin": "DERIVED",
        "outputPaths": [
          "/framework",
          "/timezoneSources",
          "/timezoneSourceEvidence"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "derived",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 1,
        "id": "runtime.process_snapshot",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/runtimeObservation/processes"
        ],
        "provider": "toolhelp_snapshot",
        "reason": null,
        "requested": true,
        "source": "runtime",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 7,
        "id": "runtime.module_snapshot",
        "limitations": [],
        "origin": "COLLECTED",
        "outputPaths": [
          "/runtimeObservation/modules"
        ],
        "provider": "toolhelp_snapshot",
        "reason": null,
        "requested": true,
        "source": "runtime",
        "status": "COMPLETE"
      },
      {
        "availability": "AVAILABLE",
        "evidenceProduced": 0,
        "id": "derived.static_runtime_correlation",
        "limitations": [],
        "origin": "DERIVED",
        "outputPaths": [
          "/runtimeObservation/comparisons"
        ],
        "provider": "builtin",
        "reason": null,
        "requested": true,
        "source": "derived",
        "status": "COMPLETE"
      }
    ],
    "staticEvidenceIdsPreserved": [
      "s:0013c730720baf8b6c9f0868f01280bab114698b3fb678c80980c75e287c53bf",
      "s:0558e27faa589ce5edfcfadb70380c0fd8a0028664452e2360a1fadc0dc5c34d",
      "s:0c4e19dbdc60f26fbafa9cff8926691028d8c6db072c7b211ffb122bf64ec2bb",
      "s:1cbe33715eea51aa59503feaff85b332a2a2b3e9fe49a7891c6b512b5d121013",
      "s:1e101704f983b2c27362f53b36d5e57caf0784f85a1fa83058ccfacc748ca9c4",
      "s:23d4536f175c483c12cdf9e556be2fe8fe282db3788b0ffedd73b6335ab8dea9",
      "s:29052da0f794a696a76ebd2c0f39726983b0ab75d75c1b4d39bb58c57d5c7f9c",
      "s:29e665f28a9ea5f78ae9def79e78e8a34bc95c7f40266fe7d957209f0137307e",
      "s:2a355d6df85c60a942a5144288f64a957a0d785b0b61d76bdf84e0f3c5d15577",
      "s:385cae150312f687905d7ac1944c5f20708594231453ecfebe333a6bb786c769",
      "s:38a4daae41cd163707e28fbda33808d62924e1ecd01111a01539222388c77752",
      "s:3e02e34a5b13f4f318294bd2a357d544c518d74fcc32eb7992a9a2047a8f658c",
      "s:440ec48359add2aed339b0b90ecf314f756c021f7d6d5ba1f392b85fe4374e9e",
      "s:443309bbd66de6ea1600f6f4c8037f2f9dbe0a0811de2db8d2e9777d74a434bb",
      "s:4a99b065c20ee6944a411f02f7570886923a849c3125451fb26028e50748478a",
      "s:4b51b9f5064c9e38a9319a86aa8c0ae6370a3d15cc95fb9018d07461b0bc53db",
      "s:52e246a1216a5ad982ea4b39b47b391b77ae0384629fd8e0951b52a019d50655",
      "s:53fe679f00ee16135adad07c02e4e20f746cab99aacdfd1c54e16c0c73e0f8e9",
      "s:5c9bd5dc50f604f5b714c4e1b7a879a4cc119ff61f240cee460c42e0d0055821",
      "s:5d311a182fd1e4ae37a2b532aa75c7f09de940cb26b9898ec5b0f996fe8652a4",
      "s:5d8439e6f577da7b2567ee42276c2aca3b7cb6d32d6d084d6b7212f672f0b7cd",
      "s:5ff0dae430da859eebec2a58de4f3003d0697439141aff656547e19a5d8da4ce",
      "s:6658c1b0ed670632bfce171c984532b26c125f34c2d258ec5bea50843a7012bb",
      "s:67245f6e82e720ddd8080cd52702a44bcc55985b7e12ca49e6010d82880c9560",
      "s:689d0df126b3706a26d2aedf609acb19e1d41888eecd4599819bdc7992d9b28f",
      "s:77eab97fd963427a77a35ffb55ce16dae19499c631a51620a12ef7136b6e8b8f",
      "s:78140fc886c2cc6897ffcf59b8a60cfaaee221dafa400aec7ec7f16114589037",
      "s:79b60320dbea542a906c4cede799899d1a719b048b6d07f88fa1739390527853",
      "s:7c95e097946b5aaef6d7991e913a9fb871a03779e12617ab39db5c7eb6967b08",
      "s:88f188d639fd464b12a27573d6133ec49677580995ec9a9f549eb1e36af4aa81",
      "s:8c47960a110932f7fc4d1313d6356ee8336ee184c9f2fd8633aaaefdf8106821",
      "s:8dedee9067c66a1a5c78d9925be0a0f9dc0d77cf4c8b6bc807facd605fc82dff",
      "s:8fb45283f9b9e73ac1a8f293400aab93e780227198eec1a9f0037b02b701bbfe",
      "s:93d3f3fdc95cfb2bbd2bb35b20a53f137ce4b4603483d0d6b0201ecf56eae4a7",
      "s:95f8b909c5d86f04683289580537a01690eeec39740c68ea929f8451b8a4fa3c",
      "s:97b52c7c2e7b8f0209d98752f1283ba48c5719d8df566093e43232b9c50334a2",
      "s:9847b55f256c0366720704d204b9df5eb9ec76e72e7dd6a6c5a094a1fedfca8d",
      "s:9a5de281d443d4df3ed896002b51a2598e133820b6d74af3eaa7d1ac70c9c6fc",
      "s:9c2a0df3ec8aaca4b4898d372a3073922a418f0d659e0b3d887cd22b95f76455",
      "s:9e1837d0a9993e53eb421b5239498bc6200872e8329da1cc5d484db7c704da16",
      "s:a4dfdded18e1a46747307695d0d40efe034f9567592e8bbdf8384a8f780bd4d0",
      "s:a58fa5671b66782693418b3fb1d2b3325c996eb8f26266dee57b45c50b73089e",
      "s:a9e13bc9046e3b177bb2047a99d60dbeca762fab0e812b13549a795bc81ceae5",
      "s:af9a3a4a874ac856b1ce47cf26f8f8020d9586954c20db8cb33de4e4f6aad256",
      "s:b6ece93f09597a568e0023b5a6d436d7de916a2d4028b51d4415b107bbbc256a",
      "s:b88378b21d8ccb3b4794d61c159def76861a70f379e2a9bbcb0805eeff0cc1e6",
      "s:c0f8f7e87ce614594a9207a485222d51ad9acb8e15c0769728932bd9cc03c202",
      "s:c2cbacd026be81eff4cd91a563a6718feb69697c9f6f15f7eeac9db7d5ed3111",
      "s:ce79373af8ab583822c4ef7edabb2282d837857a1c95d1b4acfe9f80a03a3c2a",
      "s:cfdd72e3f9fdcf41185ec61fcc3aace12db70804ccf9ed26095abf5db452df12",
      "s:df15f27d87864c41c3845786e386152e9bcedd358c8904ab37326939cac138b0",
      "s:e0b28fe803d4f60c1363d6c0edf721ff5539591a16fc4763907a6fc915e32124",
      "s:e0c8b04cfd78deab77a83e96f9897ab6cba3d3ce5efcf55986c9450ad1136691",
      "s:e1890c3250f9142511b1e82266fb938d90029192ec618f8a39f1b6f72c400f5a",
      "s:e44caff1af82bf61fe9790d412ee6d70c4bb67524058eb61a16d32950392904b",
      "s:e478a48758eecd37411a9e105fe1d8e2502099f71ed04c70ae5be48afa7652cd",
      "s:e60d321e2cc7ec225df84f992ec36e47314c4994cbfcae50127c6b7f5f16210f",
      "s:eb8792923303182b1714b0c69ab38456f989a5d1d4d4cee9e1937f89d40a299e",
      "s:edd390520b29ea059cfac49fc3fa65dd81f6ee691fa8cd6e8413bd0ecfec49ab",
      "s:f48bcbd14982a15bb2ea1c353863ef6c2debe6b950dd23a638a8c92f0d7b5677",
      "s:f73f842415bf23f70ed8b0b4fa769862ca97a832ac830635c6d359048c50a4f9",
      "s:f7c436d8181b205ad63bc6b97f67877df62605369bbbca0293077a7ed5a4d50c",
      "s:f998e288a098314caebfc20eec2b6653613bb5c5f5e9b91db46c74afbc0ac862",
      "s:fb94cb089ec7119d228534fb221dc17403d9ebea8074a367dd6a219b3fc6b5bc",
      "s:fbc6faba7227fe288f42fb3e752193704d96943924c3f7ad69312eb87d4959f8",
      "s:fea025e3532790c649a930b4fc1ab13fa392f436a5dd7be07367c27899b54bb2"
    ],
    "staticFieldsEquality": [
      "framework",
      "processModel",
      "timezoneSources",
      "timezoneSourceEvidence",
      "staticAnalysis"
    ],
    "validatorExit": 0,
    "staticReportSha256": "350f0ae2a38de10c7a7e6c98d1dce4c72af155aabfaa0bcd2b8d243ed3375050"
  },
  "oldCampaigns": "NOT_RUN"
}
```

## 18. A14 details

NOT_RUN. Package/ZIP not created because A03 pre-package proof is blocked.

## 19. A15 details

NOT_RUN. Package/ZIP not created because A03 pre-package proof is blocked.

## 20. A15 mandatory ordinary target

NOT_RUN. No ordinary target selected or launched. Path/hash/x64 proof/command/session/PID/creation/READY/Observer/window/events/loss/cleanup/report/package link = NOT_RUN; no claim about ping.exe compatibility.

## 21. Finite runtime/negative execution

```json
{
  "zero": "A04-zero PASS; 0 entries; not_observed_in_window only",
  "earlyIncomplete": "A04-early PASS; 0 entries; unknown",
  "DLLmissing": "A07-missing PASS; exit5; no launch",
  "DLLhashMismatch": "A07-mismatch PASS; exit5; no launch",
  "READYtimeout": "A07-ready PASS; source-identical test-only actual wait path; 0 entries/unknown/cleanup",
  "helper": "A07-helper PASS; 12 assertions; ERROR_ACCESS_DENIED; CreateProcess calls0",
  "partialLoss": "A08-partial PASS; produced65 consumed65 retained64 discard1; exit8/partial",
  "controlledEnd": "A09-controlled PASS; request true; handle signaled; exit1073741825; resources released",
  "1024Boundary": "A10-limit PASS; produced/consumed/retained1024; loss0; 1755792 behavioral bytes; terminal1120; reserveRemaining15264",
  "Unicode": "A12-unicode PASS; actual production launch",
  "ASCIIrestriction": "A12-ascii-dll PASS; exit3; no launch",
  "retries": 0,
  "firstFormalProductFailure": "NONE",
  "blocker": "A03 checker KeyError(kind) before third negative invocation"
}
```

## 22. Production isolation

```json
{
  "ANALYZER_TESTING": false,
  "fixtureNamePathRecognition": false,
  "fixtureSpecificCode": false,
  "productionHandshakeEntry": false,
  "arbitraryAPIList": false,
  "FridaFallback": false
}
```

Actual static report and partial runtime report preserve 66 static Evidence IDs and framework/processModel/timezoneSources/timezoneSourceEvidence/staticAnalysis exactly. First eight capability statuses COMPLETE.

## 23. Package manifest

NOT_RUN. Gate lacks A03 pre-package PASS. No manifest/production package created.

## 24. ZIP

NOT_RUN; filename/bytes/SHA256 = NONE.

## 25. Clean unpack smoke

NOT_RUN. A14 and A15 remain mandatory outstanding.

## 26. V0.3 protection

```json
{
  "Analyzer": "29a2bcbc57e9c6887724d52b6a9137e0755f98ada17100e4fcee75abf9fdfc00",
  "sourceInputSet": "b282a4a244ed629132bccddfb11df6e74b3a2a10f18f4a8831ada596950d0320",
  "ZIP": "66c2811e5fda1fd2c9fd1f056df0ec292d305011e9bb2e7bde0b0e2f9504de5a",
  "sourceFilesVerified": 74,
  "writes": "NO",
  "recertification": "NO"
}
```

## 27. Identity closure

```json
{
  "sourceCommit": "4d7a2aa684750e87b782d93019d3d31305505bd1",
  "sourceTree": "f6f03280eef1b5152b124e7d01d043e14359047a",
  "production": [
    {
      "path": "wp-d-evidence/final-release/analyzer.exe",
      "bytes": 799232,
      "sha256": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/analyzer.exe"
    },
    {
      "path": "wp-d-evidence/final-release/analyzer-m1-instrumentation.dll",
      "bytes": 148480,
      "sha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/analyzer-m1-instrumentation.dll"
    },
    {
      "path": "wp-d-evidence/final-release/trace_report_validate.exe",
      "bytes": 616448,
      "sha256": "c65c409b88e15e29ca373059c372b626ad1785b8898f1365dbdc9c35fecc490b",
      "frozenSource": "wp-c-evidence/final-candidate/frozen-input-snapshot/build/wp-c-final/Release/trace_report_validate.exe"
    }
  ],
  "schema": {
    "path": "schema/report-revision6.schema.json",
    "bytes": 80732,
    "sha256": "80c4662ad18f3556cde1ad1c8f9154bac9c819f28ee1af0d6672d14da8ffa811"
  },
  "profile": "v04-win32-tz-1",
  "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
  "toolchain": "accepted VS17 2022 x64 MSVC14.44.35207 WP-C build configuration reused; test-only build-02 log identifies VS17.14.41",
  "Detours": {
    "tag": "v4.0.1",
    "commit": "e4bfd6b03e50de46b47abfbd1e46b384f0c5f833",
    "vendoredSourceSetSha256": "157e4261f875b2a0f06812fec99b989177cd1139ea4f8f75b9b7ecb0003a2699",
    "license": "MIT, complete LICENSE.md retained with CREDITS.TXT",
    "coreModified": false
  },
  "detoursLibSha256": "693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842",
  "packageManifestHash": null,
  "ZIPHash": null,
  "acceptanceEvidenceInventoryHash": "97975eba3082b67a0a6be865acb0fa70552c96196460e30a17705e58ef15cf0f",
  "finalCompletionClosure": "NOT_COMPLETE"
}
```

## 28. Git state

```json
{
  "commit": "NONE this resume",
  "HEAD": "4d7a2aa684750e87b782d93019d3d31305505bd1",
  "tree": "f6f03280eef1b5152b124e7d01d043e14359047a",
  "parent": "dab30a3b14f1c30191d962554315e4c4dc641578",
  "staged": "EMPTY",
  "unstaged": "M\tV0.4_ACCEPTANCE_MAPPING.json",
  "untracked": "old nine historical exclusions retained; blocked/resumed WP-D evidence/test-only tools/reports; ordinary OBJ outputs ignored; classified in RESUME_POST_STOP_AUDIT.json",
  "push": "NONE",
  "completionCommit": "NOT_CREATED"
}
```

## 29. Current state

```json
{
  "WP-A": "PASS",
  "WP-B/M1": "PASS",
  "WP-C": "PASS",
  "WP-C checkpoint": "PASS",
  "WP-D": "BLOCKED",
  "A01-A02": "PASS",
  "A03": "NOT_RUN final / pre-package BLOCKED",
  "A04-A13": "PASS",
  "A14": "NOT_RUN",
  "A15": "NOT_RUN",
  "V0.4": "NOT COMPLETE",
  "Candidate0": "FAIL historical closed",
  "M1Candidate1": "PASS historical",
  "WPCCandidate": "PASS historical",
  "M1FixBudget": "1/2 unchanged",
  "productionRebuilt": false,
  "handledRoots": 7,
  "instrumentedRoots": 6,
  "testOnlyReadyRoot": 1,
  "rootResidue": 0,
  "packageZIP": "NOT_RUN",
  "push": "NONE"
}
```

STOP. All evidence preserved; no automatic checker fix, retry, package, A15, completion commit or later-version work.
