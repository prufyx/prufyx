### Security

- The knowledge gate treats the code it is built from, and the approval signer, as gate files that only an owner signature covers. A bot key may approve only a member change and a narrow onboarding batch: it approves no reviewed rule, no line attestation, no gate file and no baseline entry. Bot approvals of members must name the pull request's unsigned head; a bot's onboarding batch file is never removed; and dropping a removed-project entry from the onboarding guard needs a gate approval.
