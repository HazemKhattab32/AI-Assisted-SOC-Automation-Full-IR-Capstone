# Ticketing decision (Week 2 deliverable)

**Status:** proposed by Member 3/4 for team confirmation. Not implemented yet (the workflow produces a `ticket_draft` JSON only).

**Decision:** use **Google Sheets (or a CSV file) as the ticket log** for the capstone. Keep **TheHive as the production target** and document it in the report.

**Why**
- TheHive needs about 7.5 GB RAM for its Docker stack. The team laptops already run ELK, n8n and Ollama, and the AI laptop has 16 GB total.
- A sheet needs no extra server, is easy to show in a demo, and the team can read it without a login to another system.
- The `ticket_draft` JSON already has the fields a ticket needs (title, severity, host, user, indicators, description, enrichment, AI summary). Moving to TheHive later means changing one output node, not the playbooks.

**Trade-offs:** no case workflow, no assignments, no audit trail like TheHive. Say this in the report.

**Rules (same as the rest of the workflow):** credentials live in n8n Credentials only. Nothing disruptive is executed from a ticket.
