### Fixed

- QA gate, CRD oracle: a listed community project without data is accepted only with the answer `scan` gives for it (exit 11 and a report that names the project and the pair as not checked, with nothing else claimed). The earlier refusal, and any other answer, is an error; exit 0 is a wrong pass and exit 10 a mismatch.
- QA gate: exit 2 (call not understood) where an answer is expected is now an error. A name no list holds must still be refused.
