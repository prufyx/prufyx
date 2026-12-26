### Security

- The knowledge gate admits a bot-signed onboarding batch only for whole new API groups named after the repository owner, at most one batch and five projects in 24 hours by the base branch's commit times.
- One onboarding batch can be undone by an owner-approved change that removes exactly its table rows and targets (`approval sign --subject onboardingUndo`).
