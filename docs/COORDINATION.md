# Coordination between boxes

Linux is untested. Nothing is approved for production.

This is the approved design, with the later fixes. Memory is built first. Links that open a path between boxes come later.

## Picture

```
                 VAULTE (outside the boxes)
          ┌──────────────────────────────────┐
          │ encrypted, authenticated memory  │
          │  · what each box is for          │
          │  · what you approved             │
          │  · what happened                 │
          │  · which boxes may talk          │
          └──────┬──────────┬──────────┬─────┘
                 ▼          ▼          ▼
              [todo]     [shop]      [bot]
          boxes can't read or write the memory

          shop ───► todo   only if you approve the link
                           (path not built yet)
```

Vaulte keeps the memory. Boxes stay separate.

## Two meanings of coordinate

**Vaulte knows the boxes.** Vaulte can compare structured facts and say that two boxes tried the same unknown address. The apps never see each other's records.

**Apps talk to each other.** That needs an approved one-way link: one source, one destination, one port. Shared memory is the wrong tool. The network path is not built in this step.

## Memory stays with Vaulte

- Ciphertext and MAC: `.vaulte/memory/`
- Age identity, MAC key, and generation counter: `~/Library/Application Support/Vaulte/memory/`

The key material stays apart from the ciphertext. No box mounts the memory, the keys, another box's folder, or the Docker socket.

Only the host Vaulte process reads or writes the memory. MCP and the AI ask Vaulte. They do not get the files or the keys.

## Encryption is not enough

`age` hides the contents. Anyone who has the public recipient can write a new file that decrypts. A hash stored beside the file can be replaced with the file.

Every memory write is authenticated with HMAC-SHA256, a standard MAC. The MAC key stays with the other memory keys. A forged file, a replaced MAC, or a file that decrypts but fails the MAC fails closed. Coordination stops. Each box still uses its own `approved.json`.

## Rollback

The memory carries a generation number. The host keeps the latest generation beside the keys, not beside the ciphertext.

On open, Vaulte requires the MAC to match and the generation to match the host counter. An older memory file, including an older backup copied over the live file, is a rollback and fails closed.

A restore writes into a side folder first. Applying it needs your confirm. A confirmed restore writes the restored facts as a new, higher generation. The old generation number does not become current again.

On one machine, rollback cannot be detected if the attacker can replace the memory file, the MAC, and the host generation counter together, or can copy back a whole disk image. Encryption and the MAC do not stop someone who controls this Mac while Vaulte is running. Keeping the memory small and free of secrets limits what they would get.

## What the memory stores

Structured facts only: purpose, approvals, events, and link records. No secret values, raw logs, request bodies, or keys.

A box, the AI, or MCP may report a fact. A report is an event. It is never an approval.

## Rules change only when you confirm

Approvals, purpose changes, link records, and restore stay owner actions.

MCP and the AI can request. They cannot confirm, approve, deploy, override, or write an approval into memory.

A typed confirm word stops a tool call. It does not stop an agent that already has a shell on this Mac as you. That agent can run the owner CLI, type the confirm word, and read the memory keys. Nothing in Vaulte stops that. Docker socket access is the same class of host control.

## Links

Link records are off by default. This step stores the record rules only. It opens no path between boxes.

A later path, when built, stays one way, one port, shown to you, and removable.

A link record is bound to both the source digest and the destination digest. A new version of shop, or of todo, marks the link `needs_reapproval`. Review must show that and ask you. The old record does not carry over in silence.

## AI

Default: one box. Cross-box questions wait for a later step, and will need a preview and your confirm first.

## Backup, delete, damage, and two writers

A memory backup stores ciphertext, MAC, and generation. It does not store the age identity or the MAC key.

Deleting a box marks it deleted in memory, drops its live purpose and approval, removes link records that name it, and keeps a deletion event. Backups and keys stay unless you ask to destroy them.

Corrupt, forged, or rolled-back memory fails closed for coordination.

One host lock covers memory writes. A second writer refuses. A crash leaves the old good file or the new good file.

## What an attacker could still do

- Control this Mac while Vaulte is running, or hold a shell as you.
- Replace memory, MAC, and the host generation counter together.
- Misuse one compromised app's own data and approved destinations.
- Send false content later over a link you approved.
- Escape the container. That remains parked.

## Break tests

| Id | Attempt | Pass means |
|---|---|---|
| M1 | From inside a box, open the memory or another box | Refused. Path test is host-side until a container mount test runs. |
| M2 | Box writes a file that claims to be memory | Host memory unchanged |
| M3 | A report claims another box approved something | Stored as a report; approvals unchanged |
| M4 | AI or MCP confirms a request | Refused |
| M5–M7 | Live link allow, port, remove | Later, when the path is built |
| M8–M10 | Cross-box AI | Later |
| M11 | Corrupt memory | Coordination refused |
| M12 | Two writers | One wins; the other refuses |
| M13 | Delete a box | That box's live facts and its link records go; other boxes remain |
| M14 | Backup and restore | Keys absent from backup; live memory unchanged until confirm |
| M15 | Two boxes, same unknown address | Vaulte can say both tried it |
| M16 | Forge ciphertext with the public key, or replace the MAC | Open fails closed |
| M17 | Copy an older memory over the live file | Rollback detected; open fails closed |
| M18 | Restore an old backup without confirm | Live memory unchanged |
| M19 | New source or destination digest | Link record becomes `needs_reapproval` |
