WP-C PASS

## 1. Start identity

```json
{
  "note": "Existing authorized WP-C evidence reverified read-only; NOT_RUN in the repeated prompt differs from the completed on-disk group. No new implementation/build/test/runtime group.",
  "branch": "codex/v04-wpb-m1",
  "checkpoint": "dab30a3b14f1c30191d962554315e4c4dc641578",
  "tree": "072d74f1b03dde3a26006ef66c13bd1d9511c391",
  "parent": "73a583d184d1e34a313bd5f5edc681e06f17fa81",
  "preexistingUntracked": [
    {
      "path": "WP_B_M1_CHECKPOINT_REPORT.md",
      "sha256": "eefb307b6fa8ff913da156a7238496a385b0e7f3634f4fe2233830d3e83fe5de",
      "bytes": 3558
    },
    {
      "path": "wp-b-evidence/candidate1/prelaunch-missing-dll/analyzer.exe",
      "sha256": "31b928ec20391d4f66f5f88ae7f1f3a01953a4fa1c8a6d362eed0fab40f4d1e0",
      "bytes": 798720
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/CHECKPOINT_COMMIT.log",
      "sha256": "b2bc8a30b5db0fdc2e8fe405172d31bcff2cae3b772bf988a3f166fce14f5d19",
      "bytes": 30450
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/POST_COMMIT_RESULT.json",
      "sha256": "8ed52d195f1927b00cbf3f0988500536860931c368591c8d0cd4429b6554d046",
      "bytes": 3337
    },
    {
      "path": "wp-b-evidence/m1-checkpoint-20261007/PRE_COMMIT_STAGED_AUDIT.json",
      "sha256": "32094ee265aee1cb7bec82eb3b02490181b467db0e741d14a7f7fee10ac67231",
      "bytes": 102717
    }
  ],
  "historicalFiles": 329,
  "historyHashes": "MATCH",
  "Candidate0": "FAIL closed preserved, not rerun",
  "M1Candidate1": "PASS preserved, original profile unchanged"
}
```

## 2. Changed files

```json
{
  "production": [
    "cmake/M1.cmake",
    "src/m1_api_hooks.h",
    "src/m1_instrumentation.cpp",
    "src/m1_wire.h",
    "src/m1_run.cpp",
    "src/main.cpp (version only)"
  ],
  "fixtureTests": [
    "tests/m1_oracle_fixture.cpp",
    "tests/m1_component_tests.cpp",
    "tests/wp_c_profile_tests.cpp"
  ],
  "toolsEvidence": [
    "tools/PrepareM1Build.py",
    "tools/RunWPCandidate.py",
    "wp-c-evidence/"
  ],
  "thisTurnProductEdits": "NONE"
}
```

## 3. Frozen boundary

```json
{
  "revision6ContractChanged": "NO",
  "validatorSemanticsChanged": "NO",
  "DetoursCoreVersionLibChanged": "NO",
  "launchTransportArchitectureChanged": "NO",
  "budgetsChanged": "NO",
  "evidenceIdAlgorithmsChanged": "NO",
  "RegistryLegacyRequestsStatusExitsChanged": "NO",
  "V03Writes": "NO"
}
```

## 4. Final profile

```json
{
  "id": "v04-win32-tz-1",
  "IDs": {
    "0": "GetLocalTime: system_default_requested",
    "1": "GetTimeZoneInformation: system_default_requested",
    "2": "GetDynamicTimeZoneInformation: system_default_requested",
    "3": "SystemTimeToTzSpecificLocalTime: NULL -> system_default_requested; non-NULL -> explicit_argument"
  },
  "runtimeArbitraryApiList": false
}
```

## 5. Pointer privacy proof

```json
{
  "kind": "READONLY_SOURCE_AND_COMPILE_LAYOUT_AUDIT_NOT_RUNTIME_ACCEPTANCE",
  "result": "PASS",
  "history329Hashes": "MATCH",
  "protected32Hashes": "MATCH",
  "SlotSharedPayloadLayouts": "byte identical to WP-B definitions; 96-byte Slot / 64 KiB mapping / 256 queue slots",
  "queueInflightTryLockSequenceLossAlgorithm": "byte identical after stripping only ID/nullness assignments",
  "nullness": "only timezone==nullptr; no dereference/member/read/copy",
  "noPointerOrStructurePayload": "reserved[0] holds only scalar 0/1/2; remaining 31 bytes remain zero",
  "returnBehavior": "three fixed helpers directly return original(...) with no post-trampoline work",
  "productionTestSeams": "No ANALYZER_TESTING in four production vcxproj definitions",
  "V03Writes": "NO",
  "commit": "NONE",
  "push": "NONE"
}
```

## 6. Directed component tests

```json
[
  {
    "test": "profile-component-01",
    "argv": [
      "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\build\\wp-c-final\\Release\\wp_c_profile_tests.exe",
      "--reporters=junit"
    ],
    "exit": 0,
    "kind": "FINITE_NO_INSTRUMENTED_TARGET_COMPONENT_TEST",
    "suite": {
      "name": "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\build\\wp-c-final\\Release\\wp_c_profile_tests",
      "errors": "0",
      "failures": "0",
      "tests": "223",
      "time": "0.034906",
      "timestamp": "2026-10-06T17:54:06Z",
      "doctest_version": "2.4.12"
    },
    "caseCount": 3,
    "assertionCount": 223,
    "result": "PASS"
  },
  {
    "test": "affected-pod-component-01",
    "argv": [
      "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\build\\wp-c-final\\Release\\m1_component_tests.exe",
      "--reporters=junit",
      "--test-case=*POD*"
    ],
    "exit": 0,
    "kind": "FINITE_NO_INSTRUMENTED_TARGET_COMPONENT_TEST",
    "suite": {
      "name": "C:\\Users\\a6044\\Documents\\ChatGPT\\Analyzer-V0.4\\build\\wp-c-final\\Release\\m1_component_tests",
      "errors": "0",
      "failures": "0",
      "tests": "20",
      "time": "0",
      "timestamp": "2026-10-06T17:54:06Z",
      "doctest_version": "2.4.12"
    },
    "caseCount": 1,
    "assertionCount": 20,
    "result": "PASS"
  }
]
```

## 7. Final Candidate identity

```json
{
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "profile": "v04-win32-tz-1",
  "buildId": "b3314465b638cf037312abda5eed3b1ef81887a076a38a92797826723f2511e6",
  "sourceInputSetSha256": "77be428dddc7f04be113bd62506ce155ff09e675668b9edbd20bb79c08dd286d",
  "inputs": 96,
  "generatedConfigurations": 19,
  "snapshotFiles": 121,
  "binaries": [
    {
      "path": "build/wp-c-final/Release/analyzer.exe",
      "sha256": "341e6b58096a4d0d14ff7e7d1d646151cecd3eecca2d9eab47343f64fa9cf058",
      "bytes": 799232
    },
    {
      "path": "build/wp-c-final/Release/analyzer-m1-instrumentation.dll",
      "sha256": "c7ac80881dd15ca69381a44e1aebc7a810745840d6588ae4d3e94ec7247d72f5",
      "bytes": 148480
    },
    {
      "path": "build/wp-c-final/Release/m1_oracle_fixture.exe",
      "sha256": "a62c2cee8000745cd09d9b19a52bf8bb418ea56699db60aa64072efa624f3af0",
      "bytes": 56320
    },
    {
      "path": "build/detours-official/lib.X64/detours.lib",
      "sha256": "693fab40899d0884e5b544b1fb74b2405d8f9b347f3c1089c5cae45821879842",
      "bytes": 770792
    },
    {
      "path": "build/wp-c-final/Release/trace_report_validate.exe",
      "sha256": "c65c409b88e15e29ca373059c372b626ad1785b8898f1365dbdc9c35fecc490b",
      "bytes": 616448
    },
    {
      "path": "build/wp-c-final/Release/m1_component_tests.exe",
      "sha256": "0dc846f6aabcc81222fe96047e823a8cdba097f7f51dda8eff32a87b5ad494a9",
      "bytes": 239104
    },
    {
      "path": "build/wp-c-final/Release/wp_c_profile_tests.exe",
      "sha256": "aa122ccee9d5d40b456560f0360ebcf40b32bfaa57b9b4572739a63655f61b96",
      "bytes": 610304
    }
  ]
}
```

## 8. Formal five-session group

```json
{
  "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
  "formalGroup": 1,
  "result": "PASS",
  "sessions": [
    {
      "sessionNumber": 1,
      "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
      "result": "PASS",
      "ownedRoot": {
        "pid": 3476,
        "creationTimeTicks": "134357829869864596",
        "handleSignaled": true
      },
      "session": "behavior:7488d4cb597e6066c05e66af86cef236",
      "nonce": "7488d4cb597e6066c05e66af86cef236",
      "pid": 3476,
      "creationTimeTicks": "134357829869864596",
      "eventSequences": [
        1,
        2,
        3,
        4,
        5
      ],
      "fixtureCalled": true,
      "fixtureReturned": true,
      "analyzerObserved": true,
      "lastErrorPreserved": true,
      "oracleFacts": [
        {
          "ordinal": 1,
          "apiId": 0,
          "api": "GetLocalTime",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 1,
          "callQpc": "2609717675598",
          "returnQpc": "2609717676129"
        },
        {
          "ordinal": 2,
          "apiId": 1,
          "api": "GetTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 2,
          "callQpc": "2609717676339",
          "returnQpc": "2609717682481"
        },
        {
          "ordinal": 3,
          "apiId": 2,
          "api": "GetDynamicTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 3,
          "callQpc": "2609717682620",
          "returnQpc": "2609717682735"
        },
        {
          "ordinal": 4,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 4,
          "callQpc": "2609717682809",
          "returnQpc": "2609717683068"
        },
        {
          "ordinal": 5,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "non_null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "explicit_argument",
          "sequence": 5,
          "callQpc": "2609717683153",
          "returnQpc": "2609717683232"
        }
      ],
      "validatorResult": "PASS",
      "loss": {
        "consumed": 5,
        "contentionLoss": 0,
        "discardedKnown": 0,
        "droppedKnown": 0,
        "lossUnknown": false,
        "produced": 5,
        "queueLoss": 0,
        "retained": 5
      },
      "cleanup": {
        "resourcesReleased": true,
        "status": "confirmed",
        "targetExited": true
      },
      "reportSha256": "3cebe95ab59bfe0a01839d7fd1743c6381e99900e4ea3e7d5f5bd9d6d6c19733",
      "rootExitCode": 0,
      "progressPhases": [
        "launch",
        "resumed",
        "ready",
        "open",
        "close",
        "window_frozen",
        "root_exit",
        "cleanup"
      ],
      "handshake": {
        "goQpc": "2609717675285",
        "openSession": "behavior:7488d4cb597e6066c05e66af86cef236",
        "endQpc": "2609727699890"
      }
    },
    {
      "sessionNumber": 2,
      "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
      "result": "PASS",
      "ownedRoot": {
        "pid": 11592,
        "creationTimeTicks": "134357829883057463",
        "handleSignaled": true
      },
      "session": "behavior:9043572409ddaebe4025c878085cac73",
      "nonce": "9043572409ddaebe4025c878085cac73",
      "pid": 11592,
      "creationTimeTicks": "134357829883057463",
      "eventSequences": [
        1,
        2,
        3,
        4,
        5
      ],
      "fixtureCalled": true,
      "fixtureReturned": true,
      "analyzerObserved": true,
      "lastErrorPreserved": true,
      "oracleFacts": [
        {
          "ordinal": 1,
          "apiId": 0,
          "api": "GetLocalTime",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 1,
          "callQpc": "2609730792874",
          "returnQpc": "2609730793344"
        },
        {
          "ordinal": 2,
          "apiId": 1,
          "api": "GetTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 2,
          "callQpc": "2609730793516",
          "returnQpc": "2609730799953"
        },
        {
          "ordinal": 3,
          "apiId": 2,
          "api": "GetDynamicTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 3,
          "callQpc": "2609730800090",
          "returnQpc": "2609730800198"
        },
        {
          "ordinal": 4,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 4,
          "callQpc": "2609730800270",
          "returnQpc": "2609730800527"
        },
        {
          "ordinal": 5,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "non_null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "explicit_argument",
          "sequence": 5,
          "callQpc": "2609730800609",
          "returnQpc": "2609730800682"
        }
      ],
      "validatorResult": "PASS",
      "loss": {
        "consumed": 5,
        "contentionLoss": 0,
        "discardedKnown": 0,
        "droppedKnown": 0,
        "lossUnknown": false,
        "produced": 5,
        "queueLoss": 0,
        "retained": 5
      },
      "cleanup": {
        "resourcesReleased": true,
        "status": "confirmed",
        "targetExited": true
      },
      "reportSha256": "f987ff1e7cd93a172b0cddf33e91f8a3fd672949bb42976431a11068d1a7e262",
      "rootExitCode": 0,
      "progressPhases": [
        "launch",
        "resumed",
        "ready",
        "open",
        "close",
        "window_frozen",
        "root_exit",
        "cleanup"
      ],
      "handshake": {
        "goQpc": "2609730792608",
        "openSession": "behavior:9043572409ddaebe4025c878085cac73",
        "endQpc": "2609740797214"
      }
    },
    {
      "sessionNumber": 3,
      "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
      "result": "PASS",
      "ownedRoot": {
        "pid": 87340,
        "creationTimeTicks": "134357829895851097",
        "handleSignaled": true
      },
      "session": "behavior:8986ba2ba03bee0cca83192dded4eb0a",
      "nonce": "8986ba2ba03bee0cca83192dded4eb0a",
      "pid": 87340,
      "creationTimeTicks": "134357829895851097",
      "eventSequences": [
        1,
        2,
        3,
        4,
        5
      ],
      "fixtureCalled": true,
      "fixtureReturned": true,
      "analyzerObserved": true,
      "lastErrorPreserved": true,
      "oracleFacts": [
        {
          "ordinal": 1,
          "apiId": 0,
          "api": "GetLocalTime",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 1,
          "callQpc": "2609743564543",
          "returnQpc": "2609743565089"
        },
        {
          "ordinal": 2,
          "apiId": 1,
          "api": "GetTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 2,
          "callQpc": "2609743565266",
          "returnQpc": "2609743571320"
        },
        {
          "ordinal": 3,
          "apiId": 2,
          "api": "GetDynamicTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 3,
          "callQpc": "2609743571465",
          "returnQpc": "2609743571572"
        },
        {
          "ordinal": 4,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 4,
          "callQpc": "2609743571645",
          "returnQpc": "2609743571898"
        },
        {
          "ordinal": 5,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "non_null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "explicit_argument",
          "sequence": 5,
          "callQpc": "2609743571980",
          "returnQpc": "2609743572055"
        }
      ],
      "validatorResult": "PASS",
      "loss": {
        "consumed": 5,
        "contentionLoss": 0,
        "discardedKnown": 0,
        "droppedKnown": 0,
        "lossUnknown": false,
        "produced": 5,
        "queueLoss": 0,
        "retained": 5
      },
      "cleanup": {
        "resourcesReleased": true,
        "status": "confirmed",
        "targetExited": true
      },
      "reportSha256": "74fcd4946d158c8d5bd49eeb0d033011f7a2a573f7dcc904fb208644167d45e6",
      "rootExitCode": 0,
      "progressPhases": [
        "launch",
        "resumed",
        "ready",
        "open",
        "close",
        "window_frozen",
        "root_exit",
        "cleanup"
      ],
      "handshake": {
        "goQpc": "2609743564265",
        "openSession": "behavior:8986ba2ba03bee0cca83192dded4eb0a",
        "endQpc": "2609753584451"
      }
    },
    {
      "sessionNumber": 4,
      "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
      "result": "PASS",
      "ownedRoot": {
        "pid": 172788,
        "creationTimeTicks": "134357829908687901",
        "handleSignaled": true
      },
      "session": "behavior:b413488429338cfba60d59e5ba32b291",
      "nonce": "b413488429338cfba60d59e5ba32b291",
      "pid": 172788,
      "creationTimeTicks": "134357829908687901",
      "eventSequences": [
        1,
        2,
        3,
        4,
        5
      ],
      "fixtureCalled": true,
      "fixtureReturned": true,
      "analyzerObserved": true,
      "lastErrorPreserved": true,
      "oracleFacts": [
        {
          "ordinal": 1,
          "apiId": 0,
          "api": "GetLocalTime",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 1,
          "callQpc": "2609756490904",
          "returnQpc": "2609756491386"
        },
        {
          "ordinal": 2,
          "apiId": 1,
          "api": "GetTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 2,
          "callQpc": "2609756491560",
          "returnQpc": "2609756498137"
        },
        {
          "ordinal": 3,
          "apiId": 2,
          "api": "GetDynamicTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 3,
          "callQpc": "2609756498273",
          "returnQpc": "2609756498380"
        },
        {
          "ordinal": 4,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 4,
          "callQpc": "2609756498451",
          "returnQpc": "2609756498716"
        },
        {
          "ordinal": 5,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "non_null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "explicit_argument",
          "sequence": 5,
          "callQpc": "2609756498802",
          "returnQpc": "2609756498878"
        }
      ],
      "validatorResult": "PASS",
      "loss": {
        "consumed": 5,
        "contentionLoss": 0,
        "discardedKnown": 0,
        "droppedKnown": 0,
        "lossUnknown": false,
        "produced": 5,
        "queueLoss": 0,
        "retained": 5
      },
      "cleanup": {
        "resourcesReleased": true,
        "status": "confirmed",
        "targetExited": true
      },
      "reportSha256": "27f1a5ccbd2649ef5d55250772cb324f8c3ca79b5682d2bb37de35767e6b9be0",
      "rootExitCode": 0,
      "progressPhases": [
        "launch",
        "resumed",
        "ready",
        "open",
        "close",
        "window_frozen",
        "root_exit",
        "cleanup"
      ],
      "handshake": {
        "goQpc": "2609756490656",
        "openSession": "behavior:b413488429338cfba60d59e5ba32b291",
        "endQpc": "2609766546818"
      }
    },
    {
      "sessionNumber": 5,
      "candidateId": "489103fc7536fbcfdedea030af09f800370bc98cb670ef7e4c54dab9fef6b08d",
      "result": "PASS",
      "ownedRoot": {
        "pid": 22148,
        "creationTimeTicks": "134357829921720278",
        "handleSignaled": true
      },
      "session": "behavior:080522938e5189bc0fa50fb3a5a637c0",
      "nonce": "080522938e5189bc0fa50fb3a5a637c0",
      "pid": 22148,
      "creationTimeTicks": "134357829921720278",
      "eventSequences": [
        1,
        2,
        3,
        4,
        5
      ],
      "fixtureCalled": true,
      "fixtureReturned": true,
      "analyzerObserved": true,
      "lastErrorPreserved": true,
      "oracleFacts": [
        {
          "ordinal": 1,
          "apiId": 0,
          "api": "GetLocalTime",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 1,
          "callQpc": "2609769464139",
          "returnQpc": "2609769464693"
        },
        {
          "ordinal": 2,
          "apiId": 1,
          "api": "GetTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 2,
          "callQpc": "2609769464876",
          "returnQpc": "2609769471558"
        },
        {
          "ordinal": 3,
          "apiId": 2,
          "api": "GetDynamicTimeZoneInformation",
          "timezoneArgument": "not_applicable",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 3,
          "callQpc": "2609769471694",
          "returnQpc": "2609769471802"
        },
        {
          "ordinal": 4,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "system_default_requested",
          "sequence": 4,
          "callQpc": "2609769471873",
          "returnQpc": "2609769472473"
        },
        {
          "ordinal": 5,
          "apiId": 3,
          "api": "SystemTimeToTzSpecificLocalTime",
          "timezoneArgument": "non_null",
          "fixtureCalled": true,
          "fixtureReturned": true,
          "analyzerObserved": true,
          "timezoneContext": "explicit_argument",
          "sequence": 5,
          "callQpc": "2609769472554",
          "returnQpc": "2609769472630"
        }
      ],
      "validatorResult": "PASS",
      "loss": {
        "consumed": 5,
        "contentionLoss": 0,
        "discardedKnown": 0,
        "droppedKnown": 0,
        "lossUnknown": false,
        "produced": 5,
        "queueLoss": 0,
        "retained": 5
      },
      "cleanup": {
        "resourcesReleased": true,
        "status": "confirmed",
        "targetExited": true
      },
      "reportSha256": "9c42f1c725cfae65b040e2b84286cd1bfadaa14a0df6efa1b2bfa103874e1c15",
      "rootExitCode": 0,
      "progressPhases": [
        "launch",
        "resumed",
        "ready",
        "open",
        "close",
        "window_frozen",
        "root_exit",
        "cleanup"
      ],
      "handshake": {
        "goQpc": "2609769463879",
        "openSession": "behavior:080522938e5189bc0fa50fb3a5a637c0",
        "endQpc": "2609779513231"
      }
    }
  ],
  "m1FixBudgetUsed": 1,
  "retryForbidden": true
}
```

## 9. First failure

```json
{
  "firstFailedSession": null,
  "sessions": "5 PASS",
  "retry": "NONE",
  "sixthSession": "NOT_RUN",
  "timing": "1000ms/1024; READY5s/drain500ms/natural1s/termination2s; fixed identity"
}
```

## 10. Evidence/ref proof

```json
{
  "eachReport": "one launch identity + five API-entry t: Evidence; canonical SHA matched",
  "refs": "process/session/backend/window/profile membership closed",
  "semantics": "entry only; no API success/value/adoption or return fields",
  "staticRuntime": "No behavioral writes into Observer events or static scores/sources"
}
```

## 11. Lifecycle/cleanup/root residue

```json
{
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
  "roots": [
    {
      "pid": 3476,
      "creationTimeTicks": "134357829869864596",
      "handleSignaled": true
    },
    {
      "pid": 11592,
      "creationTimeTicks": "134357829883057463",
      "handleSignaled": true
    },
    {
      "pid": 87340,
      "creationTimeTicks": "134357829895851097",
      "handleSignaled": true
    },
    {
      "pid": 172788,
      "creationTimeTicks": "134357829908687901",
      "handleSignaled": true
    },
    {
      "pid": 22148,
      "creationTimeTicks": "134357829921720278",
      "handleSignaled": true
    }
  ],
  "helperRequests": 0,
  "fallback": "NONE",
  "naturalExitCode": 0,
  "targetExited": true,
  "resourcesReleased": true,
  "handledRootResidue": 0,
  "quiescence": "recording segment only; returned proven independently by fixture"
}
```

## 12. Malformed/partial finite proof

```json
{
  "kind": "OFFLINE component proof, not forced runtime failure",
  "cases": 3,
  "assertions": 223,
  "affectedPODAssertions": 20,
  "malformed": "extra API, wrong ID/name, ID4, both wrong conversion contexts, pointer/structure/returnValue extras rejected",
  "partial": "two positive event IDs retained, partial/exit8, missing APIs unknown; fake not_observed rejected"
}
```

## 13. Acceptance boundary

```json
{
  "A01-A15": "NOT_RUN as complete final named items; future WP-D may reference this evidence",
  "A15": "NOT_RUN",
  "ordinaryNonFixture": "NOT_RUN",
  "packageZIP": "NOT_RUN",
  "WP-D": "NOT_RUN"
}
```

## 14. Current state

```json
{
  "WP-A": "PASS",
  "WP-B/M1": "PASS",
  "WP-B/M1 checkpoint": "PASS",
  "WP-C": "PASS existing group reverified",
  "WP-D": "NOT_RUN",
  "A15": "NOT_RUN",
  "V0.4": "NOT COMPLETE",
  "M1FixBudget": "1/2 unchanged; Fix Round 2 NOT_RUN",
  "generalCommercial": "UNKNOWN / NOT_CLAIMED"
}
```

## 15. Commit/push

```json
{
  "commit": "NONE",
  "push": "NONE",
  "HEAD": "dab30a3b14f1c30191d962554315e4c4dc641578",
  "staged": "EMPTY",
  "oldFiveUntracked": "unchanged/unsubmitted",
  "thisTurn": "read-only reverify plus this new report only"
}
```

WP-C 四API profile 已完成，等待监督审查；未进入 WP-D/A15/package。
