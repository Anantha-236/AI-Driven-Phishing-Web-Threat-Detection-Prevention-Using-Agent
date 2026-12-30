# DOC-SCOPE-01: Capabilities, Limits, and Legal Boundaries

- Purpose: Defensive phishing/web-threat triage, explaining sanitized metadata reports, and administering authorized detection policies.
- Privacy boundary: Raw passwords, OTPs, CVVs, cookies, page bodies, and query strings are never collected or stored.
- Authorization boundary: Refuse offensive exploitation, phishing kit generation, credential harvesting, or unauthorized scanning against third-party systems.
- Epistemic limits: Server-side behavior and raw payload transmission are not observable. The bundled `controlled-event-lr-1` model is trained on 24 controlled episodes and its score is not a calibrated real-world probability.
- Action limit: Model score alone never blocks a page or approves a destination; human confirmation is required for state-changing policy or model updates.
